import type { Request, Response } from 'express';
import { rateLimit } from 'express-rate-limit';
import { loadEnv } from '../utils/env.js';
import { getKnownLoginDevice, hashLoginIdentifier } from '../utils/login-device.js';
import { clientIp, positiveInt, tooManyAttempts } from '../utils/rate-limit.js';

loadEnv();

const windowMs = positiveInt('LOGIN_RATE_LIMIT_WINDOW_MINUTES', 15) * 60 * 1000;

function account(req: Request): string {
  return hashLoginIdentifier(req.body?.usernameOrEmail);
}

function isKnownDevice(req: Request): boolean {
  return getKnownLoginDevice(req) !== undefined;
}

function createLimiter(
  scope: string,
  limit: number,
  keyGenerator: (req: Request) => string,
  skip: (req: Request) => boolean = isKnownDevice,
) {
  return rateLimit({
    windowMs,
    limit,
    keyGenerator,
    skip,
    standardHeaders: false,
    legacyHeaders: false,
    // Only rejected credentials (401) use up attempts.
    skipSuccessfulRequests: true,
    requestWasSuccessful: (req: Request, res: Response) => res.statusCode !== 401,
    handler: tooManyAttempts(`login-${scope}`, 'Too many login attempts. Please try again later.', windowMs),
  });
}

const maxPerAccountAndIp = positiveInt('LOGIN_RATE_LIMIT_MAX', 10);

/**
 * Limits failed logins per address, per account and address, and per account from
 * anywhere. The last one holds even when a client can fake its address.
 *
 * A browser that has logged in to the account before is counted on its own instead, so
 * a stranger who uses up the account's attempts can't lock its owner out there.
 *
 * User and admin login share these counters, because both check the same passwords.
 * Counts are kept in memory, so each server process has its own.
 */
export const loginRateLimit = [
  createLimiter(
    'device',
    maxPerAccountAndIp,
    (req) => getKnownLoginDevice(req) ?? '',
    (req) => !isKnownDevice(req),
  ),
  createLimiter('ip', positiveInt('LOGIN_RATE_LIMIT_IP_MAX', 100), clientIp),
  createLimiter('account-ip', maxPerAccountAndIp, (req) => `${clientIp(req)}|${account(req)}`),
  createLimiter('account', positiveInt('LOGIN_RATE_LIMIT_ACCOUNT_MAX', 50), account),
];
