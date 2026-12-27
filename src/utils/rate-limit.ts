import type { Request, Response } from 'express';
import { ipKeyGenerator } from 'express-rate-limit';
import logger from './logger.js';

export function positiveInt(name: string, fallback: number): number {
  const value = Number(process.env[name]);
  return Number.isInteger(value) && value > 0 ? value : fallback;
}

export function clientIp(req: Request): string {
  return ipKeyGenerator(req.ip ?? 'unknown');
}

/** The shared 429 answer. `scope` only goes to the log, so clients can't tell which limit they hit. */
export function tooManyAttempts(scope: string, message: string, windowMs: number) {
  return (req: Request, res: Response): void => {
    const resetTime = (req as Request & { rateLimit?: { resetTime?: Date } }).rateLimit?.resetTime;
    const retryAfter = Math.max(1, Math.ceil(((resetTime?.getTime() ?? Date.now() + windowMs) - Date.now()) / 1000));

    logger.warn('[RATE LIMIT] Request blocked', { requestId: req.requestId, scope, ip: req.ip });
    res.set('Retry-After', String(retryAfter));
    res.status(429).json({ error: message, code: 'TOO_MANY_ATTEMPTS', retryAfter });
  };
}
