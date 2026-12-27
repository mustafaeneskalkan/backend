import Session from '../../src/models/session.js';
import User from '../../src/models/user.js';
import { createSession, createUser, PASSWORD } from '../helpers/account.js';
import { useTestDatabase } from '../helpers/database.js';

describe('User model', () => {
  useTestDatabase();

  it('stores a hash of the password and compares against it', async () => {
    const { _id } = await createUser();
    const user = (await User.findById(_id))!;

    expect(user.password).not.toContain(PASSWORD);
    expect(await user.comparePassword(PASSWORD)).toBe(true);
    expect(await user.comparePassword('Different123')).toBe(false);
  });

  it('keeps the password and sessions when another field changes', async () => {
    const user = await createUser();
    await createSession(user);
    const { password, passwordChangedAt } = user;

    user.name = 'New name';
    await user.save();

    const saved = (await User.findById(user._id))!;
    expect(saved.name).toBe('New name');
    expect(saved.password).toBe(password);
    expect(saved.passwordChangedAt).toEqual(passwordChangedAt);
    expect(await Session.countDocuments({ userId: user._id })).toBe(1);
  });

  it('ends only that user\'s sessions when the password changes', async () => {
    const user = await createUser();
    const other = await createUser({ username: 'other', email: 'other@example.com' });
    await createSession(user);
    await createSession(other);
    const before = user.passwordChangedAt!;

    await user.changePassword('Replaced123');

    const saved = (await User.findById(user._id))!;
    expect(await saved.comparePassword('Replaced123')).toBe(true);
    expect(await saved.comparePassword(PASSWORD)).toBe(false);
    expect(saved.passwordChangedAt!.getTime()).toBeGreaterThan(before.getTime());
    expect(await Session.countDocuments({ userId: user._id })).toBe(0);
    expect(await Session.countDocuments({ userId: other._id })).toBe(1);
  });

  it('leaves the password hash out of JSON', async () => {
    const user = await createUser();
    const json = JSON.parse(JSON.stringify(user));

    expect(json.username).toBe('tester');
    expect(json).not.toHaveProperty('password');
  });

  it('rejects a second account whose email differs only in case', async () => {
    await User.init(); // Wait for the unique index
    await createUser();

    await expect(createUser({ username: 'other', email: 'TESTER@example.com' })).rejects.toMatchObject({ code: 11000 });
  });

  it('gives new accounts the User role and an unverified email', async () => {
    const user = await createUser();

    expect(user.role).toBe('User');
    expect(user.emailVerification?.emailVerified).toBe(false);
  });
});
