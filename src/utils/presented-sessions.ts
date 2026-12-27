import type { Request } from 'express';
import jwt from 'jsonwebtoken';
import { ACCESS_TOKEN_COOKIE_NAME, REFRESH_TOKEN_COOKIE_NAME } from './cookies.js';

export interface PresentedSession {
  userId: string;
  sessionId: string;
}

/**
 * The sessions named by the request's access and refresh cookies. Signatures are checked,
 * but expired tokens count too, so this is only good for ending a session, never for
 * authenticating one. The two can differ when a browser holds a user and an admin session.
 */
export function getPresentedSessions(req: Request): PresentedSession[] {
  const sessions = new Map<string, PresentedSession>();

  for (const [cookie, secret] of [
    [ACCESS_TOKEN_COOKIE_NAME, process.env.JWT_ACCESS_SECRET],
    [REFRESH_TOKEN_COOKIE_NAME, process.env.JWT_REFRESH_SECRET],
  ] as const) {
    const token = req.cookies?.[cookie];
    if (typeof token !== 'string' || !secret) continue;

    try {
      const { userId, sessionId } = jwt.verify(token, secret, { ignoreExpiration: true }) as Partial<PresentedSession>;
      if (typeof userId === 'string' && typeof sessionId === 'string') {
        sessions.set(sessionId, { userId, sessionId });
      }
    } catch {
      // Not a token of ours, so it names no session
    }
  }

  return [...sessions.values()];
}
