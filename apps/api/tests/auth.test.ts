import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createTestContext } from './helpers.js';
import type { TestContext } from './helpers.js';

describe('authentication', () => {
  let ctx: TestContext;

  beforeEach(() => {
    ctx = createTestContext();
  });

  afterEach(() => {
    ctx.close();
  });

  it('registers an account, creates an owner workspace and sets an HttpOnly cookie', async () => {
    const agent = request.agent(ctx.app);
    const res = await agent.post('/api/v1/auth/register').send({
      email: 'Founder@Example.com',
      password: 'correct horse battery staple',
      displayName: 'Founder',
      organizationName: 'Acme Security',
    });
    expect(res.status).toBe(201);
    expect(res.body.user.email).toBe('founder@example.com');
    expect(res.body.role).toBe('owner');
    expect(res.body.organization.id).toMatch(/^org_/);
    const cookies = (res.headers['set-cookie'] as unknown as string[]) ?? [];
    expect(cookies.length).toBeGreaterThan(0);
    expect(cookies[0]).toMatch(/HttpOnly/i);
    expect(cookies[0]).toMatch(/SameSite=Lax/i);

    const me = await agent.get('/api/v1/auth/me');
    expect(me.status).toBe(200);
    expect(me.body.user.email).toBe('founder@example.com');
    expect(me.body.organization.name).toBe('Acme Security');
    expect(me.body.role).toBe('owner');
  });

  it('never stores the plaintext password', async () => {
    const res = await request(ctx.app).post('/api/v1/auth/register').send({
      email: 'hash@example.com',
      password: 'correct horse battery staple',
      displayName: 'Hash',
      organizationName: 'Hash Org',
    });
    expect(res.status).toBe(201);
    const row = ctx.db.prepare('SELECT password_hash FROM users WHERE email = ?').get('hash@example.com') as { password_hash: string };
    expect(row.password_hash).not.toContain('correct horse');
    expect(row.password_hash.startsWith('scrypt$')).toBe(true);
  });

  it('rejects a weak password and an invalid email with field details', async () => {
    const res = await request(ctx.app).post('/api/v1/auth/register').send({
      email: 'not-an-email',
      password: 'short',
      displayName: 'X',
      organizationName: 'Y',
    });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_FAILED');
    const paths = (res.body.error.details.issues as Array<{ path: string }>).map((i) => i.path);
    expect(paths).toContain('email');
    expect(paths).toContain('password');
  });

  it('rejects a duplicate email with 409', async () => {
    const body = {
      email: 'dupe@example.com',
      password: 'correct horse battery staple',
      displayName: 'Dupe',
      organizationName: 'Dupe Org',
    };
    expect((await request(ctx.app).post('/api/v1/auth/register').send(body)).status).toBe(201);
    const second = await request(ctx.app).post('/api/v1/auth/register').send({ ...body, organizationName: 'Other Org' });
    expect(second.status).toBe(409);
    expect(second.body.error.code).toBe('CONFLICT');
  });

  it('logs in with correct credentials and rejects wrong credentials with one generic message', async () => {
    await request(ctx.app).post('/api/v1/auth/register').send({
      email: 'login@example.com',
      password: 'correct horse battery staple',
      displayName: 'Login',
      organizationName: 'Login Org',
    });
    const wrong = await request(ctx.app).post('/api/v1/auth/login').send({ email: 'login@example.com', password: 'wrong password!!' });
    expect(wrong.status).toBe(401);
    expect(wrong.body.error.message).toBe('Invalid email or password.');

    const unknown = await request(ctx.app).post('/api/v1/auth/login').send({ email: 'nobody@example.com', password: 'wrong password!!' });
    expect(unknown.status).toBe(401);
    expect(unknown.body.error.message).toBe('Invalid email or password.');

    const agent = request.agent(ctx.app);
    const ok = await agent.post('/api/v1/auth/login').send({ email: 'login@example.com', password: 'correct horse battery staple' });
    expect(ok.status).toBe(200);
    expect(ok.body.role).toBe('owner');
  });

  it('invalidates the session on logout', async () => {
    const agent = request.agent(ctx.app);
    await agent.post('/api/v1/auth/register').send({
      email: 'logout@example.com',
      password: 'correct horse battery staple',
      displayName: 'Logout',
      organizationName: 'Logout Org',
    });
    expect((await agent.get('/api/v1/auth/me')).status).toBe(200);
    expect((await agent.post('/api/v1/auth/logout').send({})).status).toBe(200);
    expect((await agent.get('/api/v1/auth/me')).status).toBe(401);
  });

  it('records auth events in the audit log', async () => {
    const res = await request(ctx.app).post('/api/v1/auth/register').send({
      email: 'audit@example.com',
      password: 'correct horse battery staple',
      displayName: 'Audit',
      organizationName: 'Audit Org',
    });
    const rows = ctx.db.prepare('SELECT action FROM audit_logs WHERE organization_id = ? ORDER BY created_at, id').all(res.body.organization.id) as Array<{
      action: string;
    }>;
    const actions = rows.map((r) => r.action);
    expect(actions).toContain('auth.register');
    expect(actions).toContain('auth.login');
  });
});
