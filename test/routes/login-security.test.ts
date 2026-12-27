import { jest } from '@jest/globals';
import request from 'supertest';

const PASSWORD = 'Password123';

const makeUser = (username: string) => ({
  _id: username,
  username,
  email: `${username}@example.com`,
  role: 'User',
  comparePassword: async (candidate: string) => candidate === PASSWORD,
  save: async () => undefined,
});

const findOne = jest.fn(async (filter: any) => {
  const username = filter.username ?? filter.email?.split('@')[0];
  return username === 'nobody' ? null : makeUser(username);
});

async function setup(env: Record<string, string> = {}) {
  Object.assign(process.env, { JWT_ACCESS_SECRET: 'test-access-secret' }, env);

  jest.unstable_mockModule('../../src/models/user.js', () => ({
    default: { findOne, findById: jest.fn(), create: jest.fn() },
  }));
  jest.unstable_mockModule('../../src/models/session.js', () => ({
    default: {
      deleteMany: async () => undefined,
      find: () => ({ sort: () => ({ select: () => ({ lean: async () => [] }) }) }),
      create: async () => undefined,
    },
  }));

  const { createApp } = await import('../../src/app.js');
  const agent = request.agent(createApp());
  const { body } = await agent.get('/csrf-token');

  return (path: string, payload: object, ip?: string) => {
    const req = agent.post(path).set('x-xsrf-token', body.csrfToken);
    if (ip) req.set('x-forwarded-for', ip);
    return req.send(payload);
  };
}

describe('login security', () => {
  const originalEnv = { ...process.env };

  beforeEach(() => {
    jest.resetModules();
    findOne.mockClear();
  });

  afterEach(() => {
    process.env = { ...originalEnv };
  });

  it.each([
    ['/api/users/login', { usernameOrEmail: { a: 1 }, password: PASSWORD }, 'usernameOrEmail'],
    ['/api/users/login', { usernameOrEmail: 'alice', password: ['x'] }, 'password'],
    ['/api/admin/auth/login', { usernameOrEmail: { a: 1 }, password: PASSWORD }, 'usernameOrEmail'],
    ['/api/users/register', { username: ['abc'], email: 'a@b.co', password: PASSWORD }, 'username'],
    ['/api/users/verify-email', { token: {} }, 'token'],
    ['/api/users/verify-email-change', { token: {} }, 'token'],
    ['/api/users/resend-verification', { email: ['a@b.co'] }, 'email'],
    ['/api/users/request-password-change', { email: ['a@b.co'] }, 'email'],
    ['/api/users/reset-password', { token: 'x', newPassword: 12345678 }, 'newPassword'],
  ])('%s rejects a non-string field before any query', async (path, payload, field) => {
    const post = await setup();

    const res = await post(path, payload);

    expect(res.status).toBe(400);
    expect(res.body.code).toBe('INVALID_FIELD_TYPE');
    expect(res.body.details).toContain(field);
    expect(findOne).not.toHaveBeenCalled();
  });

  it('blocks an account after too many failures, across both login routes and spellings', async () => {
    const post = await setup({ LOGIN_RATE_LIMIT_MAX: '3' });
    const wrong = { password: 'wrong' };

    expect((await post('/api/users/login', { usernameOrEmail: 'alice', ...wrong })).status).toBe(401);
    expect((await post('/api/users/login', { usernameOrEmail: ' Alice ', ...wrong })).status).toBe(401);
    expect((await post('/api/admin/auth/login', { usernameOrEmail: 'alice', ...wrong })).status).toBe(401);

    const blocked = await post('/api/users/login', { usernameOrEmail: 'alice', password: PASSWORD });
    expect(blocked.status).toBe(429);
    expect(blocked.body.code).toBe('TOO_MANY_ATTEMPTS');
    expect(blocked.body.retryAfter).toBeGreaterThan(0);
    expect(blocked.headers['retry-after']).toBe(String(blocked.body.retryAfter));
    expect((await post('/api/admin/auth/login', { usernameOrEmail: 'alice', ...wrong })).status).toBe(429);

    // Another account from the same address is unaffected.
    expect((await post('/api/users/login', { usernameOrEmail: 'bob', password: PASSWORD })).status).toBe(200);
  });

  it('does not count successful logins or incomplete requests', async () => {
    const post = await setup({ LOGIN_RATE_LIMIT_MAX: '2' });

    for (let i = 0; i < 4; i++) {
      expect((await post('/api/users/login', { usernameOrEmail: 'alice', password: PASSWORD })).status).toBe(200);
      expect((await post('/api/users/login', { usernameOrEmail: 'alice' })).status).toBe(400);
    }
  });

  it('limits failures per address across accounts, and TRUST_PROXY tells clients apart', async () => {
    const post = await setup({ LOGIN_RATE_LIMIT_IP_MAX: '2', TRUST_PROXY: '1' });
    const attempt = (usernameOrEmail: string, ip: string) =>
      post('/api/users/login', { usernameOrEmail, password: 'wrong' }, ip);

    expect((await attempt('nobody', '203.0.113.1')).status).toBe(401);
    expect((await attempt('bob', '203.0.113.1')).status).toBe(401);
    expect((await attempt('carol', '203.0.113.1')).status).toBe(429);
    expect((await attempt('carol', '203.0.113.2')).status).toBe(401);
  });
});
