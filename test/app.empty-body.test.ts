import request from 'supertest';
import { createApp } from '../src/app.js';

describe('requests without a body', () => {
  it('returns a validation error instead of a server error', async () => {
    const agent = request.agent(createApp());
    const { body } = await agent.get('/csrf-token').expect(200);

    const res = await agent.post('/api/users/login').set('x-xsrf-token', body.csrfToken).expect(400);

    expect(res.body.error).toBe('Missing required fields');
  });
});
