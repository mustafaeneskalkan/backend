import { jest } from '@jest/globals';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import type { Express } from 'express';

process.env.JWT_ACCESS_SECRET = 'test-access-secret';
process.env.JWT_REFRESH_SECRET = 'test-refresh-secret';

let user: any;
let session: any;

jest.unstable_mockModule('../../src/models/user.js', () => ({
  default: { findById: jest.fn(async () => user) },
}));

jest.unstable_mockModule('../../src/models/session.js', () => ({
  default: {
    findOne: jest.fn(async () => session),
    updateOne: jest.fn(async () => ({})),
    deleteOne: jest.fn(async () => ({})),
  },
}));

const { createApp } = await import('../../src/app.js');
const { hashRefreshToken } = await import('../../src/utils/token-hash.js');

const now = () => Math.floor(Date.now() / 1000);

function sign(secret: string, iat = now(), lifetime = 900): string {
  return jwt.sign({ userId: 'user-1', sessionId: 'session-1', iat, exp: iat + lifetime }, secret);
}

function postRefresh(app: Express, url: string, refreshToken: string) {
  return request(app)
    .post(url)
    .set('x-xsrf-token', 'csrf')
    .set('Cookie', `XSRF-TOKEN=csrf; sessionId=session-1; refreshToken=${refreshToken}`);
}

describe('session authentication', () => {
  const app = createApp();

  beforeEach(() => {
    delete process.env.CMS_ORIGIN;
    user = { _id: 'user-1', username: 'admin', role: 'Admin', emailVerification: { emailVerified: true } };
    session = { _id: 'db-1', sessionId: 'session-1', lastActivity: new Date() };
  });

  const getSession = (accessToken: string) =>
    request(app).get('/api/users/session').set('Cookie', `accessToken=${accessToken}`);

  it('accepts a token issued in the same second as the password change', async () => {
    const iat = now();
    user.passwordChangedAt = new Date(iat * 1000 + 900);

    expect((await getSession(sign('test-access-secret', iat))).status).toBe(200);
  });

  it('rejects a token issued before the password change', async () => {
    const iat = now() - 10;
    user.passwordChangedAt = new Date((iat + 1) * 1000);

    const res = await getSession(sign('test-access-secret', iat));
    expect(res.status).toBe(401);
    expect(res.body.code).toBe('PASSWORD_CHANGED');
  });

  it('tells expired access tokens apart from invalid ones', async () => {
    const expired = await getSession(sign('test-access-secret', now() - 3600));
    expect(expired.status).toBe(401);
    expect(expired.body.code).toBe('TOKEN_EXPIRED');

    const invalid = await getSession('not-a-token');
    expect(invalid.status).toBe(401);
    expect(invalid.body.code).toBe('TOKEN_INVALID');
  });

  it('tells expired refresh tokens apart from invalid ones', async () => {
    const expired = await postRefresh(app, '/api/users/refresh-token', sign('test-refresh-secret', now() - 3600));
    expect(expired.body.code).toBe('REFRESH_TOKEN_EXPIRED');

    const invalid = await postRefresh(app, '/api/users/refresh-token', 'not-a-token');
    expect(invalid.body.code).toBe('REFRESH_TOKEN_INVALID');
  });

  describe('POST /api/admin/auth/refresh-token', () => {
    const url = '/api/admin/auth/refresh-token';
    let refreshToken: string;

    beforeEach(() => {
      refreshToken = sign('test-refresh-secret');
      session.refreshTokenHash = hashRefreshToken(refreshToken);
    });

    it('rotates the cookies on the admin path', async () => {
      const res = await postRefresh(app, url, refreshToken);

      expect(res.status).toBe(200);
      const cookies = res.headers['set-cookie'] as unknown as string[];
      expect(cookies.find((c) => c.startsWith('accessToken='))).toContain('Path=/;');
      expect(cookies.find((c) => c.startsWith('refreshToken='))).toContain('Path=/api/backend/api/admin/auth;');
    });

    it('requires a verified admin', async () => {
      user.role = 'User';
      expect((await postRefresh(app, url, refreshToken)).body.code).toBe('INSUFFICIENT_PERMISSIONS');

      user.role = 'Admin';
      user.emailVerification.emailVerified = false;
      expect((await postRefresh(app, url, refreshToken)).body.code).toBe('EMAIL_NOT_VERIFIED');
    });

    it('applies the CMS origin restriction', async () => {
      process.env.CMS_ORIGIN = 'https://cms.example.com';

      const blocked = await postRefresh(app, url, refreshToken).set('origin', 'https://other.example.com');
      expect(blocked.body.code).toBe('CMS_ORIGIN_BLOCKED');

      const allowed = await postRefresh(app, url, refreshToken).set('origin', 'https://cms.example.com');
      expect(allowed.status).toBe(200);
    });
  });
});
