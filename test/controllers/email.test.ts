import { jest } from '@jest/globals';
import type { IUser } from '../../src/models/user.js';
import { useTestDatabase } from '../helpers/database.js';

const sendMail = jest.fn(async (..._args: string[]) => undefined);
jest.unstable_mockModule('../../src/utils/nodemailer.js', () => ({ default: sendMail }));

const { createApp } = await import('../../src/app.js');
const { default: User } = await import('../../src/models/user.js');
const { createClient, createUser } = await import('../helpers/account.js');

const VERIFIED = { emailVerification: { emailVerified: true } };

const app = createApp();

function lastMail(): { to: string; token: string } {
  const [to, , text] = sendMail.mock.calls.at(-1)!;
  return { to: to!, token: /token=([\w.-]+)/.exec(text!)![1]! };
}

async function reload(user: IUser): Promise<IUser> {
  return (await User.findById(user._id))!;
}

describe('email verification and change', () => {
  useTestDatabase();

  beforeEach(() => {
    sendMail.mockClear();
  });

  it('verifies the address with the emailed token, once', async () => {
    const user = await createUser();
    const post = await createClient(app);
    await post('/api/users/resend-verification', { email: user.email }).expect(200);
    const { to, token } = lastMail();
    expect(to).toBe(user.email);

    await post('/api/users/verify-email', { token }).expect(200);
    expect((await reload(user)).emailVerification?.emailVerified).toBe(true);

    await post('/api/users/verify-email', { token }).expect(400);
  });

  it('rejects an invalid or expired verification token', async () => {
    const user = await createUser();
    const post = await createClient(app);
    await post('/api/users/resend-verification', { email: user.email }).expect(200);
    const { token } = lastMail();
    await User.updateOne(
      { _id: user._id },
      { 'emailVerification.verificationTokenExpires': new Date(Date.now() - 1000) },
    );

    await post('/api/users/verify-email', { token: 'not-a-token' }).expect(400);
    await post('/api/users/verify-email', { token }).expect(400);
    expect((await reload(user)).emailVerification?.emailVerified).toBe(false);
  });

  it('switches to a new address only once it is confirmed', async () => {
    const user = await createUser(VERIFIED);
    const post = await createClient(app, user);

    await post('/api/users/change-email', { newEmail: 'New@Example.com' }).expect(200);
    const { to, token } = lastMail();
    expect(to.toLowerCase()).toBe('new@example.com');
    expect((await reload(user)).email).toBe('tester@example.com');

    await post('/api/users/verify-email-change', { token }).expect(200);
    expect((await reload(user)).email).toBe('new@example.com');

    await post('/api/users/verify-email-change', { token }).expect(400);
  });

  it('refuses an address that another account uses', async () => {
    const user = await createUser(VERIFIED);
    await createUser({ username: 'other', email: 'taken@example.com' });
    const post = await createClient(app, user);

    await post('/api/users/change-email', { newEmail: 'Taken@example.com' }).expect(400);
    expect(sendMail).not.toHaveBeenCalled();
  });

  it('refuses to confirm an address that was taken in the meantime', async () => {
    const user = await createUser(VERIFIED);
    const post = await createClient(app, user);
    await post('/api/users/change-email', { newEmail: 'new@example.com' }).expect(200);
    const { token } = lastMail();
    await createUser({ username: 'other', email: 'new@example.com' });

    await post('/api/users/verify-email-change', { token }).expect(400);
    expect((await reload(user)).email).toBe('tester@example.com');
  });

  it('requires a verified address before changing it', async () => {
    const user = await createUser();
    const post = await createClient(app, user);

    const res = await post('/api/users/change-email', { newEmail: 'new@example.com' });
    expect(res.status).toBe(403);
    expect(res.body.code).toBe('EMAIL_NOT_VERIFIED');
    expect(sendMail).not.toHaveBeenCalled();
  });
});
