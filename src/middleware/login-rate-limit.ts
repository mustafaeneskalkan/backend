import crypto from 'crypto';
import type { Request, Response } from 'express';
import { ipKeyGenerator, rateLimit } from 'express-rate-limit';
import { loadEnv } from '../utils/env.js';
import logger from '../utils/logger.js';

loadEnv();

function positiveInt(name: string, fallback: number): number {
  const value = Number(process.env[name]);
  return Number.isInteger(value) && value > 0 ? value : fallback;
}

const windowMs = positiveInt('LOGIN_RATE_LIMIT_WINDOW_MINUTES', 15) * 60 * 1000;

function clientIp(req: Request): string {
  return ipKeyGenerator(req.ip ?? 'unknown');
}

/** Normalized the way the User model does it, so spacing or case can't earn extra attempts. */
function accountKey(req: Request): string {
  const identifier = String(req.body?.usernameOrEmail ?? '').trim().toLowerCase();
  const hash = crypto.createHash('sha256').update(identifier).digest('hex');
  return `${clientIp(req)}|${hash}`;
}

function createLimiter(scope: string, limit: number, keyGenerator: (req: Request) => string) {
  return rateLimit({
    windowMs,
    limit,
    keyGenerator,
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

/**
 * Limits failed logins per client address, and more tightly per account and address.
 * User and admin login share these counters, because both check the same passwords.
 * Counts are kept in memory, so each server process has its own.
 */
export const loginRateLimit = [
  createLimiter('ip', positiveInt('LOGIN_RATE_LIMIT_IP_MAX', 100), clientIp),
  createLimiter('account', positiveInt('LOGIN_RATE_LIMIT_MAX', 10), accountKey),
];
