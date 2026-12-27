import { jest } from '@jest/globals';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { useTestDatabase } from '../helpers/database.js';

const sendMail = jest.fn(async (..._args: string[]) => undefined);
jest.unstable_mockModule('../../src/utils/nodemailer.js', () => ({ default: sendMail }));

const { createApp } = await import('../../src/app.js');
const { default: User } = await import('../../src/models/user.js');
const { default: Session } = await import('../../src/models/session.js');
const { createClient, createSession, createUser, PASSWORD } = await import('../helpers/account.js');

const MAIL_ERROR = 'connect ECONNREFUSED 127.0.0.1:465';

const app = createApp();

function clearedCookies(res: request.Response): string[] {
  const cookies = (res.headers['set-cookie'] ?? []) as unknown as string[];
  return cookies.filter((c) => c.includes('Expires=Thu, 01 Jan 1970')).map((c) => c.split('=')[0]!);
}

describe('auth responses', () => {
  useTestDatabase();

  beforeEach(() => {
    sendMail.mockReset();
    sendMail.mockResolvedValue(undefined);
  });

  describe('logout', () => {
    async function logout(cookies: Record<string, string>) {
      const { csrfToken } = (await request(app).get('/csrf-token')).body;
      const cookie = Object.entries({ 'XSRF-TOKEN': csrfToken, ...cookies }).map(([k, v]) => `${k}=${v}`);
      return request(app).post('/api/users/logout').set('x-xsrf-token', csrfToken).set('Cookie', cookie.join('; '));
    }

    const sign = (payload: object, secret: string, expiresIn: number) => jwt.sign(payload, secret, { expiresIn });

    it.each([
      ['a valid access token', 'accessToken', 'JWT_ACCESS_SECRET', 60],
      ['an expired access token', 'accessToken', 'JWT_ACCESS_SECRET', -60],
      ['only a refresh token', 'refreshToken', 'JWT_REFRESH_SECRET', 60],
    ])('ends only the presented session, with %s', async (_name, cookie, secret, expiresIn) => {
      const user = await createUser();
      const sessionId = await createSession(user);
      const other = await createSession(user);

      const res = await logout({ [cookie]: sign({ userId: user._id, sessionId }, process.env[secret]!, expiresIn) });

      expect(res.status).toBe(200);
      expect(clearedCookies(res)).toEqual(expect.arrayContaining(['accessToken', 'refreshToken', 'sessionId']));
      expect((await Session.find()).map((s) => s.sessionId)).toEqual([other]);
    });

    it('clears the cookies without a valid session, and ignores a forged token', async () => {
      const user = await createUser();
      const sessionId = await createSession(user);
      const forged = sign({ userId: user._id, sessionId }, 'another-secret', 60);

      for (const cookies of [{}, { accessToken: 'garbage' }, { accessToken: forged }]) {
        const res = await logout(cookies);
        expect(res.status).toBe(200);
        expect(clearedCookies(res)).toContain('accessToken');
      }
      expect(await Session.countDocuments()).toBe(1);
    });

    it('still requires the CSRF token', async () => {
      const res = await request(app).post('/api/users/logout');
      expect(res.status).toBe(403);
      expect(clearedCookies(res)).toEqual([]);
    });
  });

  describe('registration', () => {
    const account = { username: 'newcomer', email: 'new@example.com', password: PASSWORD };

    it('returns the role', async () => {
      const post = await createClient(app);
      const res = await post('/api/users/register', account).expect(201);
      expect(res.body.user.role).toBe('User');
    });

    it('succeeds when the mail fails, and another email can be requested', async () => {
      sendMail.mockRejectedValueOnce(new Error(MAIL_ERROR));
      const post = await createClient(app);

      const res = await post('/api/users/register', account).expect(201);
      expect(res.body.session.sessionId).toEqual(expect.any(String));
      expect(res.body.message).toContain('could not be sent');
      expect(res.text).not.toContain('ECONNREFUSED');

      await post('/api/users/resend-verification', { email: account.email }).expect(200);
      const token = /token=([\w.-]+)/.exec(sendMail.mock.calls.at(-1)![2]!)![1]!;
      await post('/api/users/verify-email', { token }).expect(200);
    });
  });

  describe('account privacy', () => {
    it.each(['/api/users/login', '/api/admin/auth/login'])(
      '%s answers the same for an unknown account and a wrong password',
      async (path) => {
        await createUser();
        const post = await createClient(app);

        for (const usernameOrEmail of ['tester', 'tester@example.com', 'nobody', 'nobody@example.com']) {
          const res = await post(path, { usernameOrEmail, password: 'Wrong1234' });
          expect(res.status).toBe(401);
          expect(res.body).toEqual({ error: 'Invalid credentials', code: 'INVALID_CREDENTIALS' });
        }
      },
    );

    it.each(['/api/users/resend-verification', '/api/users/request-password-change'])(
      '%s answers the same for any account state, also when the mail fails',
      async (path) => {
        await createUser();
        await createUser({
          username: 'verified',
          email: 'verified@example.com',
          emailVerification: { emailVerified: true },
        });
        const post = await createClient(app);

        const unknown = await post(path, { email: 'nobody@example.com' }).expect(200);
        expect(sendMail).not.toHaveBeenCalled();

        sendMail.mockRejectedValue(new Error(MAIL_ERROR));
        for (const email of ['tester@example.com', 'verified@example.com']) {
          const res = await post(path, { email });
          expect(res.status).toBe(200);
          expect(res.body).toEqual(unknown.body);
        }
        expect(sendMail).toHaveBeenCalled();
      },
    );

    it('does not wait for the mail server', async () => {
      await createUser();
      sendMail.mockReturnValue(new Promise(() => undefined));
      const post = await createClient(app);

      await post('/api/users/request-password-change', { email: 'tester@example.com' }).expect(200);
      await post('/api/users/resend-verification', { email: 'tester@example.com' }).expect(200);
      expect(sendMail).toHaveBeenCalledTimes(2);
    });
  });

  describe('server errors', () => {
    it('hide the cause', async () => {
      const findOne = jest.spyOn(User, 'findOne').mockRejectedValueOnce(new Error('connect ECONNREFUSED 127.0.0.1:27017'));
      const post = await createClient(app);

      const res = await post('/api/users/login', { usernameOrEmail: 'tester', password: PASSWORD });
      findOne.mockRestore();

      expect(res.status).toBe(500);
      expect(res.body).toEqual({ error: 'Internal Server Error', code: 'INTERNAL_ERROR' });
    });

    it('do not cover malformed JSON, which stays a 400', async () => {
      const res = await request(app).post('/api/users/login').set('Content-Type', 'application/json').send('{"a":');
      expect(res.status).toBe(400);
      expect(res.body.error).toMatch(/JSON/);
    });
  });
});
