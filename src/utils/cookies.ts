import type { CookieOptions, Response } from 'express';

type SameSite = 'lax' | 'strict' | 'none';

export const CSRF_COOKIE_NAME = process.env.CSRF_COOKIE_NAME || 'XSRF-TOKEN';
export const ACCESS_TOKEN_COOKIE_NAME = process.env.ACCESS_TOKEN_COOKIE_NAME || 'accessToken';
export const REFRESH_TOKEN_COOKIE_NAME = process.env.REFRESH_TOKEN_COOKIE_NAME || 'refreshToken';
export const SESSION_ID_COOKIE_NAME = process.env.SESSION_ID_COOKIE_NAME || 'sessionId';
export const LOGIN_DEVICE_COOKIE_NAME = process.env.LOGIN_DEVICE_COOKIE_NAME || 'loginDevice';

function getSameSite(): SameSite {
  const envDefault = (process.env.NODE_ENV || 'development') === 'production' ? 'strict' : 'lax';
  const raw = (process.env.COOKIE_SAME_SITE || envDefault).toLowerCase();
  if (raw === 'strict' || raw === 'none' || raw === 'lax') return raw;
  return envDefault as SameSite;
}

function getSecure(): boolean {
  const raw = process.env.COOKIE_SECURE;
  if (raw === undefined) return (process.env.NODE_ENV || 'development') === 'production';
  return raw === 'true';
}

function getDomain(): string | undefined {
  const domain = process.env.COOKIE_DOMAIN;
  return domain && domain.trim().length > 0 ? domain.trim() : undefined;
}

export function getCsrfCookieOptions(): CookieOptions {
  return {
    httpOnly: false,
    sameSite: getSameSite(),
    secure: getSecure(),
    domain: getDomain(),
    path: '/',
  };
}

export function getAuthCookieOptions(maxAgeMs: number, path = '/'): CookieOptions {
  return {
    httpOnly: true,
    sameSite: getSameSite(),
    secure: getSecure(),
    domain: getDomain(),
    path,
    maxAge: maxAgeMs,
  };
}

export const USER_COOKIE_PATH = '/api/users';

// Used by earlier versions. Only cleared, never set.
const LEGACY_ADMIN_COOKIE_PATH = '/api/backend/api/admin/auth/login';

/**
 * Path of the admin refresh and session cookies, as the browser sees it.
 * Set ADMIN_COOKIE_PATH if a proxy serves this API under another prefix,
 * e.g. /api/backend/api/admin/auth for a proxy at /api/backend.
 */
export function getAdminCookiePath(): string {
  return process.env.ADMIN_COOKIE_PATH?.trim() || '/api/admin/auth';
}

export function clearAuthCookies(res: Response): void {
  // Browsers only drop a cookie when name, domain and path match the ones it was set with
  const { maxAge: _maxAge, ...options } = getAuthCookieOptions(0);

  res.clearCookie(ACCESS_TOKEN_COOKIE_NAME, options);
  for (const path of new Set([USER_COOKIE_PATH, getAdminCookiePath(), LEGACY_ADMIN_COOKIE_PATH])) {
    res.clearCookie(REFRESH_TOKEN_COOKIE_NAME, { ...options, path });
    res.clearCookie(SESSION_ID_COOKIE_NAME, { ...options, path });
  }
}
