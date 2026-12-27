import type { Request, Response } from 'express';
import { ipKeyGenerator, rateLimit } from 'express-rate-limit';
import { loadEnv } from '../utils/env.js';
import logger from '../utils/logger.js';
import { getKnownLoginDevice, hashLoginIdentifier } from '../utils/login-device.js';

loadEnv();

function positiveInt(name: string, fallback: number): number {
  const value = Number(process.env[name]);
  return Number.isInteger(value) && value > 0 ? value : fallback;
}

const windowMs = positiveInt('LOGIN_RATE_LIMIT_WINDOW_MINUTES', 15) * 60 * 1000;

function clientIp(req: Request): string {
  return ipKeyGenerator(req.ip ?? 'unknown');
}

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
    handler: (req: Request, res: Response) => {
      const resetTime = (req as Request & { rateLimit?: { resetTime?: Date } }).rateLimit?.resetTime;
      const retryAfter = Math.max(1, Math.ceil(((resetTime?.getTime() ?? Date.now() + windowMs) - Date.now()) / 1000));

      logger.warn('[LOGIN] Too many failed attempts', { requestId: req.requestId, scope, ip: req.ip });
      res.set('Retry-After', String(retryAfter));
      res.status(429).json({
        error: 'Too many login attempts. Please try again later.',
        code: 'TOO_MANY_ATTEMPTS',
        retryAfter,
      });
    },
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
