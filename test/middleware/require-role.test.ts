import express from 'express';
import request from 'supertest';
import { requireRole } from '../../src/middleware/auth.js';

function appFor(user?: { role?: string }) {
  const app = express();
  app.use((req, res, next) => {
    if (user) req.user = user as NonNullable<typeof req.user>;
    next();
  });
  app.get('/admin', requireRole(['Admin']), (req, res) => {
    res.json({ ok: true });
  });
  return app;
}

describe('requireRole', () => {
  it('lets a listed role through', async () => {
    await request(appFor({ role: 'Admin' })).get('/admin').expect(200, { ok: true });
  });

  it.each([{ role: 'User' }, { role: 'admin' }, {}])('refuses %j', async (user) => {
    const res = await request(appFor(user)).get('/admin');
    expect(res.status).toBe(403);
    expect(res.body.code).toBe('INSUFFICIENT_PERMISSIONS');
  });

  it('refuses a request with no signed-in user', async () => {
    const res = await request(appFor()).get('/admin');
    expect(res.status).toBe(401);
    expect(res.body.code).toBe('NOT_AUTHENTICATED');
  });
});
