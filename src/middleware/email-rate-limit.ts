import crypto from 'crypto';
import type { Request, Response } from 'express';
import { rateLimit } from 'express-rate-limit';
import { loadEnv } from '../utils/env.js';
import { clientIp, positiveInt, tooManyAttempts } from '../utils/rate-limit.js';

loadEnv();

const windowMs = positiveInt('EMAIL_RATE_LIMIT_WINDOW_MINUTES', 60) * 60 * 1000;
const maxPerAddress = positiveInt('EMAIL_RATE_LIMIT_MAX', 5);
const maxPerIp = positiveInt('EMAIL_RATE_LIMIT_IP_MAX', 100);

function createLimiter(scope: string, limit: number, keyGenerator: (req: Request) => string) {
  return rateLimit({
    windowMs,
    limit,
    keyGenerator,
    standardHeaders: false,
    legacyHeaders: false,
    // Rejected requests send no email, so they are given back. This is not done with
    // `skipFailedRequests`, which also gives back requests whose client hangs up early,
    // and those do send email.
    skipSuccessfulRequests: true,
    requestWasSuccessful: (req: Request, res: Response) => res.statusCode >= 400,
    handler: tooManyAttempts(scope, 'Too many requests. Please try again later.', windowMs),
  });
}

/** Hashed, so that long input can't fill the memory the counts are kept in. */
function hash(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function address(field: string) {
  return (req: Request): string => hash(String(req.body?.[field] ?? '').toLowerCase());
}

/** Like `address`, but spellings that reach the same inbox (me+tag@, Gmail dots) count as one. */
function inbox(field: string) {
  return (req: Request): string => {
    const email = String(req.body?.[field] ?? '').toLowerCase();
    const at = email.lastIndexOf('@');
    const domain = email.slice(at + 1).replace(/^googlemail\.com$/, 'gmail.com');
    let name = email.slice(0, Math.max(at, 0)).replace(/(.)\+.*$/, '$1');
    if (domain === 'gmail.com') name = name.replaceAll('.', '');
    return hash(`${name}@${domain}`);
  };
}

/*
 * Each route has counts of its own, so using up one can't block another. They are kept
 * in memory, so each server process has its own.
 *
 * Password reset and resend verification count every well-formed request, whether or not
 * the account exists, so a 429 says nothing about the account. They count the exact
 * address: a stranger who uses up an account's requests has then filled its inbox with
 * links that still work, so the owner isn't locked out.
 */
export const passwordResetRateLimit = [
  createLimiter('password-reset-ip', maxPerIp, clientIp),
  createLimiter('password-reset-address', maxPerAddress, address('email')),
];

export const resendVerificationRateLimit = [
  createLimiter('resend-verification-ip', maxPerIp, clientIp),
  createLimiter('resend-verification-address', maxPerAddress, address('email')),
];

export const registerRateLimit = [
  createLimiter('register-ip', maxPerIp, clientIp),
  createLimiter('register-inbox', maxPerAddress, inbox('email')),
];

/** Needs `authenticateToken` first. Counted per account instead of per IP address. */
export const changeEmailRateLimit = [
  createLimiter('change-email-account', maxPerAddress, (req) => String(req.user!._id)),
  createLimiter('change-email-inbox', maxPerAddress, inbox('newEmail')),
];
