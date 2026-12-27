import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { jest } from '@jest/globals';
import request from 'supertest';
import { useTestDatabase } from '../helpers/database.js';

process.env.EMAIL_RATE_LIMIT_MAX = '2';
process.env.EMAIL_RATE_LIMIT_IP_MAX = '4';
process.env.TRUST_PROXY = '1';

const sendMail = jest.fn(async (..._args: string[]) => undefined);
jest.unstable_mockModule('../../src/utils/nodemailer.js', () => ({ default: sendMail }));

const { createApp } = await import('../../src/app.js');
const { PASSWORD, createClient, createUser } = await import('../helpers/account.js');

const VERIFIED = { emailVerification: { emailVerified: true } };
const RESEND = '/api/users/resend-verification';
const RESET = '/api/users/request-password-change';
const REGISTER = '/api/users/register';
const CHANGE = '/api/users/change-email';

const app = createApp();

// Counts last for the whole file, so every test uses IP and email addresses of its own.
let lastIp = 0;
const newIp = () => `203.0.113.${++lastIp}`;

describe('email rate limit', () => {
  useTestDatabase();

  beforeEach(() => {
    sendMail.mockClear();
  });

  it.each([
    ['resend-verification', RESEND],
    ['request-password-change', RESET],
  ])('%s stops at the limit from any IP, the same for unknown accounts', async (name, path) => {
    const known = `known-${name}@example.com`;
    await createUser({ email: known });
    const post = await createClient(app);

    const answers = async (email: string) => {
      const results = [];
      for (const spelling of [email, email.toUpperCase(), email]) {
        const { status, body, headers } = await post(path, { email: spelling }).set('x-forwarded-for', newIp());
        if (status === 429) {
          expect(headers['retry-after']).toBe(String(body.retryAfter));
          expect(body.retryAfter).toBeGreaterThan(3500);
          delete body.retryAfter;
        }
        results.push({ status, body });
      }
      return results;
    };

    const forKnown = await answers(known);
    expect(forKnown.map((r) => r.status)).toEqual([200, 200, 429]);
    expect(forKnown[2]!.body.code).toBe('TOO_MANY_ATTEMPTS');
    expect(sendMail).toHaveBeenCalledTimes(2);
    expect(await answers(`unknown-${name}@example.com`)).toEqual(forKnown);
  });

  it('counts each route on its own', async () => {
    const email = 'separate@example.com';
    await createUser({ email });
    const post = await createClient(app);
    const ip = newIp();

    for (const status of [200, 200, 429]) {
      await post(RESEND, { email }).set('x-forwarded-for', ip).expect(status);
    }
    await post(RESET, { email }).set('x-forwarded-for', ip).expect(200);
  });

  it('limits an IP across addresses, without counting rejected requests', async () => {
    const post = await createClient(app);
    const ip = newIp();
    const reset = (email: string, from = ip) => post(RESET, { email }).set('x-forwarded-for', from);

    for (let i = 0; i < 5; i++) await reset('not-an-email').expect(400);
    for (let i = 0; i < 4; i++) await reset(`ip-${i}@example.com`).expect(200);
    await reset('ip-4@example.com').expect(429);
    await reset('ip-4@example.com', newIp()).expect(200);
  });

  it('counts registrations per inbox, whatever the tag or Gmail dots', async () => {
    const post = await createClient(app);
    const register = (username: string, email: string) =>
      post(REGISTER, { username, email, password: PASSWORD }).set('x-forwarded-for', newIp());

    await register('first', 'some.one@gmail.com').expect(201);
    await register('first', 'someone+0@gmail.com').expect(409);
    await register('second', 'someone+1@gmail.com').expect(201);
    await register('third', 'so.meone+2@googlemail.com').expect(429);
    await register('third', 'someone@example.com').expect(201);
    expect(sendMail).toHaveBeenCalledTimes(3);
  });

  it('limits email changes per account and per receiving inbox', async () => {
    const alice = await createClient(app, await createUser({ ...VERIFIED, username: 'alice', email: 'alice@example.com' }));
    const bob = await createClient(app, await createUser({ ...VERIFIED, username: 'bob', email: 'bob@example.com' }));

    await alice(CHANGE, { newEmail: 'bob@example.com' }).expect(400);
    await alice(CHANGE, { newEmail: 'target@example.com' }).expect(200);
    await alice(CHANGE, { newEmail: 'target+1@example.com' }).expect(200);
    await alice(CHANGE, { newEmail: 'elsewhere@example.com' }).expect(429);
    await bob(CHANGE, { newEmail: 'target@example.com' }).expect(429);
    await bob(CHANGE, { newEmail: 'elsewhere@example.com' }).expect(200);
    expect(sendMail).toHaveBeenCalledTimes(3);
  });

  it('counts requests whose client hangs up before the answer', async () => {
    const { body, headers } = await request(app).get('/csrf-token');
    const post = await createClient(app);
    const server = app.listen(0);

    // Register sends its email before answering, so hold the mail until the client is gone.
    let release = () => {};
    sendMail.mockImplementation(() => new Promise<undefined>((resolve) => { release = () => resolve(undefined); }));
    try {
      for (let i = 1; i <= 2; i++) {
        const payload = JSON.stringify({ username: `hangup${i}`, email: `gone+${i}@example.com`, password: PASSWORD });
        const closed = new Promise<void>((resolve) => server.once('connection', (s) => s.once('close', () => resolve())));
        const req = http.request({
          port: (server.address() as AddressInfo).port,
          method: 'POST',
          path: REGISTER,
          agent: false,
          headers: {
            'content-type': 'application/json',
            'content-length': Buffer.byteLength(payload),
            'x-xsrf-token': body.csrfToken,
            'x-forwarded-for': newIp(),
            cookie: (headers['set-cookie'] as unknown as string[])[0]!.split(';')[0]!,
          },
        });
        req.on('error', () => {});
        req.end(payload);
        while (sendMail.mock.calls.length < i) await new Promise((resolve) => setTimeout(resolve, 10));
        req.destroy();
        await closed;
        release();
      }
    } finally {
      sendMail.mockImplementation(async () => undefined);
      await new Promise((resolve) => server.close(resolve));
    }

    await post(REGISTER, { username: 'hangup3', email: 'gone@example.com', password: PASSWORD })
      .set('x-forwarded-for', newIp())
      .expect(429);
  });
});
