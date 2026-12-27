import crypto from 'crypto';
import type { Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import type { IUser } from '../models/user.js';
import { LOGIN_DEVICE_COOKIE_NAME, getAuthCookieOptions } from './cookies.js';

const MAX_AGE_SECONDS = 90 * 24 * 60 * 60;

/** Separate from the token secrets, so a device cookie can never pass as an auth token. */
function getSecret(): string {
  const secret = process.env.JWT_REFRESH_SECRET;
  if (!secret) throw new Error('JWT_REFRESH_SECRET is not configured');
  return crypto.createHmac('sha256', secret).update('login-device').digest('hex');
}

/** Normalized the way the User model does it, so spacing or case can't earn extra attempts. */
export function hashLoginIdentifier(identifier: unknown): string {
  return crypto.createHash('sha256').update(String(identifier ?? '').trim().toLowerCase()).digest('hex');
}

/**
 * Mark this browser as one that has logged in to the account. The cookie does not log
 * anyone in. It gives the browser its own login limit, so that failed attempts made
 * elsewhere can't lock the owner out.
 */
export function rememberLoginDevice(res: Response, user: IUser): void {
  const accounts = [user.username, user.email].map(hashLoginIdentifier);
  const token = jwt.sign({ accounts, deviceId: crypto.randomUUID() }, getSecret(), {
    expiresIn: MAX_AGE_SECONDS,
  });
  res.cookie(LOGIN_DEVICE_COOKIE_NAME, token, getAuthCookieOptions(MAX_AGE_SECONDS * 1000, '/'));
}

/** The device id, if this browser has logged in before to the account it is trying now. */
export function getKnownLoginDevice(req: Request): string | undefined {
  const token = req.cookies?.[LOGIN_DEVICE_COOKIE_NAME];
  if (typeof token !== 'string') return undefined;

  try {
    const payload = jwt.verify(token, getSecret()) as { accounts?: string[]; deviceId?: string };
    const account = hashLoginIdentifier(req.body?.usernameOrEmail);
    return payload.accounts?.includes(account) ? payload.deviceId : undefined;
  } catch {
    return undefined;
  }
}
