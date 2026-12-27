import { jest } from '@jest/globals';
import jwt from 'jsonwebtoken';
import type { IUser } from '../../src/models/user.js';
import { useTestDatabase } from '../helpers/database.js';

const sendMail = jest.fn(async (..._args: string[]) => undefined);
jest.unstable_mockModule('../../src/utils/nodemailer.js', () => ({ default: sendMail }));

const { createApp } = await import('../../src/app.js');
const { default: User } = await import('../../src/models/user.js');
const { default: Session } = await import('../../src/models/session.js');
const { createClient, createSession, createUser, PASSWORD } = await import('../helpers/account.js');

const NEW_PASSWORD = 'Replaced123';

const app = createApp();

async function passwordIs(user: IUser, password: string): Promise<boolean> {
  return (await User.findById(user._id))!.comparePassword(password);
}

describe('password reset and change', () => {
  useTestDatabase();

  beforeEach(() => {
    sendMail.mockClear();
  });

  async function requestResetToken(post: Awaited<ReturnType<typeof createClient>>, email: string): Promise<string> {
    await post('/api/users/request-password-change', { email }).expect(200);
    const text = sendMail.mock.calls.at(-1)![2]!;
    return /token=([\w.-]+)/.exec(text)![1]!;
  }

  it('resets the password with the emailed token, once, and ends existing sessions', async () => {
    const user = await createUser();
    await createSession(user);
    const post = await createClient(app);

    const token = await requestResetToken(post, 'Tester@Example.com');
    expect(sendMail).toHaveBeenCalledTimes(1);
    expect(sendMail.mock.calls[0]![0]).toBe('tester@example.com');

    await post('/api/users/reset-password', { token, newPassword: NEW_PASSWORD }).expect(200);
    expect(await passwordIs(user, NEW_PASSWORD)).toBe(true);
    expect(await Session.countDocuments({ userId: user._id })).toBe(0);

    await post('/api/users/reset-password', { token, newPassword: 'Another123' }).expect(400);
    expect(await passwordIs(user, NEW_PASSWORD)).toBe(true);
  });

  it('answers the same for an unknown email and sends nothing', async () => {
    await createUser();
    const post = await createClient(app);

    const known = await post('/api/users/request-password-change', { email: 'tester@example.com' });
    sendMail.mockClear();
    const unknown = await post('/api/users/request-password-change', { email: 'nobody@example.com' });

    expect(unknown.status).toBe(known.status);
    expect(unknown.body).toEqual(known.body);
    expect(sendMail).not.toHaveBeenCalled();
  });

  it('rejects a reset token that a newer request replaced', async () => {
    const user = await createUser();
    const post = await createClient(app);
    // Issued an hour ago: two tokens signed in the same second would be identical
    const oldToken = jwt.sign(
      { userId: user._id, purpose: 'password-reset', iat: Math.floor(Date.now() / 1000) - 3600 },
      process.env.JWT_PASSWORD_RESET_SECRET!,
      { expiresIn: '2h' },
    );
    await user.setPasswordChangeToken(oldToken, new Date(Date.now() + 3_600_000));
    const newToken = await requestResetToken(post, user.email);

    await post('/api/users/reset-password', { token: oldToken, newPassword: NEW_PASSWORD }).expect(400);
    expect(await passwordIs(user, PASSWORD)).toBe(true);
    await post('/api/users/reset-password', { token: newToken, newPassword: NEW_PASSWORD }).expect(200);
  });

  it('rejects an expired reset token', async () => {
    const user = await createUser();
    const post = await createClient(app);
    const token = await requestResetToken(post, user.email);
    await User.updateOne({ _id: user._id }, { 'passwordChange.tokenExpires': new Date(Date.now() - 1000) });

    await post('/api/users/reset-password', { token, newPassword: NEW_PASSWORD }).expect(400);
    expect(await passwordIs(user, PASSWORD)).toBe(true);
  });

  it('rejects a token that was not issued for a password reset', async () => {
    const user = await createUser();
    const post = await createClient(app);
    const token = jwt.sign({ userId: user._id }, process.env.JWT_PASSWORD_RESET_SECRET!, { expiresIn: '2h' });
    await user.setPasswordChangeToken(token, new Date(Date.now() + 3_600_000));

    await post('/api/users/reset-password', { token, newPassword: NEW_PASSWORD }).expect(400);
    expect(await passwordIs(user, PASSWORD)).toBe(true);
  });

  it('keeps the reset token usable after a weak new password is refused', async () => {
    const user = await createUser();
    const post = await createClient(app);
    const token = await requestResetToken(post, user.email);

    for (const newPassword of ['Short1', 'nouppercase1', 'NOLOWERCASE1', 'NoNumbers']) {
      await post('/api/users/reset-password', { token, newPassword }).expect(400);
    }
    await post('/api/users/reset-password', { token, newPassword: NEW_PASSWORD }).expect(200);
  });

  it('changes the password of a signed-in user and ends every session', async () => {
    const user = await createUser();
    await createSession(user);
    const post = await createClient(app, user);

    await post('/api/users/change-password', { currentPassword: PASSWORD, newPassword: NEW_PASSWORD }).expect(200);

    expect(await passwordIs(user, NEW_PASSWORD)).toBe(true);
    expect(await Session.countDocuments({ userId: user._id })).toBe(0);
  });

  it('refuses a password change with the wrong current password or a weak new one', async () => {
    const user = await createUser();
    const post = await createClient(app, user);

    const wrong = await post('/api/users/change-password', { currentPassword: 'Wrong1234', newPassword: NEW_PASSWORD });
    expect(wrong.status).toBe(400);
    expect(wrong.body.code).toBe('INVALID_CURRENT_PASSWORD');
    await post('/api/users/change-password', { currentPassword: PASSWORD, newPassword: 'weak' }).expect(400);

    expect(await passwordIs(user, PASSWORD)).toBe(true);
    expect(await Session.countDocuments({ userId: user._id })).toBe(1);
  });
});
