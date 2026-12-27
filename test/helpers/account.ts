import crypto from 'node:crypto';
import type { Express } from 'express';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import Session from '../../src/models/session.js';
import User, { type IUser } from '../../src/models/user.js';
import { ACCESS_TOKEN_COOKIE_NAME } from '../../src/utils/cookies.js';

export const PASSWORD = 'Original123';

export async function createUser(overrides: Record<string, unknown> = {}): Promise<IUser> {
  return User.create({
    username: 'tester',
    email: 'tester@example.com',
    password: PASSWORD,
    // In the past, so that tokens issued by a test are always newer
    passwordChangedAt: new Date(Date.now() - 60_000),
    ...overrides,
  });
}

export async function createSession(user: IUser): Promise<string> {
  const sessionId = crypto.randomUUID();
  await Session.create({
    userId: user._id,
    sessionId,
    refreshTokenHash: 'unused',
    expiresAt: new Date(Date.now() + 60_000),
  });
  return sessionId;
}

/** Returns a function that sends POST requests with a valid CSRF token, signed in when a user is given. */
export async function createClient(app: Express, user?: IUser) {
  const agent = request.agent(app);
  const { csrfToken } = (await agent.get('/csrf-token')).body;

  if (user) {
    const sessionId = await createSession(user);
    const token = jwt.sign({ userId: user._id, sessionId }, process.env.JWT_ACCESS_SECRET!, { expiresIn: '15m' });
    agent.jar.setCookie(`${ACCESS_TOKEN_COOKIE_NAME}=${token}; Path=/`, '127.0.0.1');
  }

  return (path: string, body: object = {}) => agent.post(path).set('x-xsrf-token', csrfToken).send(body);
}
