import type { Response } from 'express';
import { jest } from '@jest/globals';

describe('cookies utils', () => {
  it('clearAuthCookies clears expected cookie names and paths', async () => {
    const { clearAuthCookies, ACCESS_TOKEN_COOKIE_NAME, REFRESH_TOKEN_COOKIE_NAME, SESSION_ID_COOKIE_NAME } =
      await import('../../src/utils/cookies.js');

    const res = {
      clearCookie: jest.fn(),
    } as unknown as Response;

    clearAuthCookies(res);

    const at = (path: string) => expect.objectContaining({ path });
    expect(res.clearCookie).toHaveBeenCalledWith(ACCESS_TOKEN_COOKIE_NAME, at('/'));
    for (const path of ['/api/users', '/api/admin/auth', '/api/backend/api/admin/auth/login']) {
      expect(res.clearCookie).toHaveBeenCalledWith(REFRESH_TOKEN_COOKIE_NAME, at(path));
      expect(res.clearCookie).toHaveBeenCalledWith(SESSION_ID_COOKIE_NAME, at(path));
    }
  });

  it('clearAuthCookies uses COOKIE_DOMAIN and a custom admin path', async () => {
    const { clearAuthCookies, REFRESH_TOKEN_COOKIE_NAME } = await import('../../src/utils/cookies.js');
    const res = { clearCookie: jest.fn() } as unknown as Response;

    process.env.COOKIE_DOMAIN = '.example.com';
    process.env.ADMIN_COOKIE_PATH = '/api/backend/api/admin/auth';
    try {
      clearAuthCookies(res);
    } finally {
      delete process.env.COOKIE_DOMAIN;
      delete process.env.ADMIN_COOKIE_PATH;
    }

    expect(res.clearCookie).toHaveBeenCalledWith(
      REFRESH_TOKEN_COOKIE_NAME,
      expect.objectContaining({ domain: '.example.com', path: '/api/backend/api/admin/auth' })
    );
  });
});
