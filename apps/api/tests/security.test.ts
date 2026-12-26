import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { AiGroundingError, AiNotConfiguredError } from '@surface/shared';
import { createTestContext, registerTestAccount } from './helpers.js';
import type { TestContext } from './helpers.js';
import { validateUpload, UPLOAD_POLICY } from '../src/upload/safeUpload.js';
import { createMockOsv, LOCKFILE_V3 } from './fixtures.js';
import { GeminiExplanationProvider } from '../src/ai/gemini.js';
import { hashPassword, verifyPassword } from '../src/lib/password.js';

describe('request hardening', () => {
  let ctx: TestContext;

  beforeEach(() => {
    ctx = createTestContext();
  });

  afterEach(() => {
    ctx.close();
  });

  it('returns 401 JSON for protected routes without a session', async () => {
    const res = await request(ctx.app).get('/api/v1/assets');
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('UNAUTHENTICATED');
  });

  it('rejects invalid input with 400 and field details', async () => {
    const account = await registerTestAccount(ctx.app);
    const res = await account.agent.post('/api/v1/assets').send({ name: '', type: 'not-a-type', criticality: 'extreme' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_FAILED');
    const paths = (res.body.error.details.issues as Array<{ path: string }>).map((i) => i.path);
    expect(paths).toContain('name');
    expect(paths).toContain('type');
    expect(paths).toContain('criticality');
  });

  it('requires application/json on state-changing requests', async () => {
    const account = await registerTestAccount(ctx.app);
    const res = await account.agent.post('/api/v1/assets').set('Content-Type', 'text/plain').send('name=x');
    expect(res.status).toBe(415);
    expect(res.body.error.code).toBe('UNSUPPORTED_MEDIA_TYPE');
  });

  it('rejects a foreign Origin on state-changing requests', async () => {
    const res = await request(ctx.app)
      .post('/api/v1/auth/login')
      .set('Origin', 'https://evil.example')
      .send({ email: 'a@example.com', password: 'whatever password' });
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('FORBIDDEN');
  });

  it('returns a JSON 404 for unknown API routes and sets security headers', async () => {
    const res = await request(ctx.app).get('/api/v1/does-not-exist');
    expect(res.status).toBe(404);
    expect(res.body.error.code).toBe('NOT_FOUND');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-frame-options']).toBe('DENY');
    expect(res.headers['x-request-id']).toBeTruthy();
    expect(res.headers['x-powered-by']).toBeUndefined();
  });

  it('exposes honest engine status in capabilities (VULNTRACE, PRIVILEGE, ATTACKMAP and GHOSTPRINT implemented)', async () => {
    const res = await request(ctx.app).get('/api/v1/capabilities');
    expect(res.status).toBe(200);
    expect(res.body.engines.map((e: { id: string }) => e.id)).toEqual(['vulntrace', 'ghostprint', 'privilege', 'attackmap']);
    const statuses = Object.fromEntries((res.body.engines as Array<{ id: string; implementationStatus: string }>).map((e) => [e.id, e.implementationStatus]));
    expect(statuses).toEqual({ vulntrace: 'implemented', ghostprint: 'implemented', privilege: 'implemented', attackmap: 'implemented' });
    const attackmap = (res.body.engines as Array<{ id: string; capabilities: { categories: string[]; usesExternalSources: boolean; relationshipTypes: string[] } }>).find((e) => e.id === 'attackmap');
    expect(attackmap?.capabilities.categories).toEqual(['attack_path']);
    expect(attackmap?.capabilities.usesExternalSources).toBe(false);
    expect(attackmap?.capabilities.relationshipTypes).toEqual(['connects_to', 'hosts', 'depends_on', 'can_access', 'administers', 'trusts', 'exposes']);
    expect(res.body.ai.configured).toBe(false);
    expect(res.body.prioritization.algorithmVersion).toBe('surface-risk-0.2');
  });

  it('reports health with database status', async () => {
    const res = await request(ctx.app).get('/api/v1/health');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('ok');
    expect(res.body.database.connected).toBe(true);
  });
});

describe('safe upload validation', () => {
  it('accepts an allowed text data file and returns its SHA-256 hash', () => {
    const content = Buffer.from('{"dependencies":{}}');
    const result = validateUpload({ filename: 'package-lock.json', mimeType: 'application/json', size: content.length, content });
    expect(result.filename).toBe('package-lock.json');
    expect(result.extension).toBe('.json');
    expect(result.contentHash).toHaveLength(64);
  });

  it('rejects path traversal names, disallowed types, binary content and oversized files', () => {
    const content = Buffer.from('hello');
    expect(() => validateUpload({ filename: '../evil.json', mimeType: 'application/json', size: content.length, content })).toThrow(/filename/i);
    expect(() => validateUpload({ filename: 'payload.exe', mimeType: 'application/octet-stream', size: content.length, content })).toThrow(/not allowed/i);
    const binary = Buffer.from([0x7b, 0x00, 0x7d]);
    expect(() => validateUpload({ filename: 'data.json', mimeType: 'application/json', size: binary.length, content: binary })).toThrow(/binary/i);
    const big = Buffer.alloc(UPLOAD_POLICY.maxBytes + 1, 0x61);
    expect(() => validateUpload({ filename: 'big.txt', mimeType: 'text/plain', size: big.length, content: big })).toThrow(/exceeds/i);
    const empty = Buffer.alloc(0);
    expect(() => validateUpload({ filename: 'empty.txt', mimeType: 'text/plain', size: 0, content: empty })).toThrow(/empty/i);
  });
});

describe('P2 security headers, rate limiting and upload policy', () => {
  it('sets a restrictive CSP on API responses and no HSTS on plain HTTP by default', async () => {
    const ctx = createTestContext();
    try {
      const res = await request(ctx.app).get('/api/v1/health');
      expect(res.headers['content-security-policy']).toBe("default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
      expect(res.headers['strict-transport-security']).toBeUndefined();
      expect(res.headers['x-content-type-options']).toBe('nosniff');
    } finally {
      ctx.close();
    }
  });

  it('sends HSTS only when enabled and the deployment is HTTPS-compatible', async () => {
    const https = createTestContext({ HSTS_ENABLED: 'true', COOKIE_SECURE: 'true' });
    try {
      const res = await request(https.app).get('/api/v1/health');
      expect(res.headers['strict-transport-security']).toBe('max-age=31536000; includeSubDomains');
    } finally {
      https.close();
    }
    const plain = createTestContext({ HSTS_ENABLED: 'true' });
    try {
      const res = await request(plain.app).get('/api/v1/health');
      expect(res.headers['strict-transport-security']).toBeUndefined();
    } finally {
      plain.close();
    }
    const disabled = createTestContext({ COOKIE_SECURE: 'true' });
    try {
      const res = await request(disabled.app).get('/api/v1/health');
      expect(res.headers['strict-transport-security']).toBeUndefined();
    } finally {
      disabled.close();
    }
  });

  it('rate limits the general API with 429 and Retry-After', async () => {
    const ctx = createTestContext({ API_RATE_LIMIT_MAX: '2', API_RATE_LIMIT_WINDOW_MS: '60000' });
    try {
      expect((await request(ctx.app).get('/api/v1/health')).status).toBe(200);
      expect((await request(ctx.app).get('/api/v1/health')).status).toBe(200);
      const limited = await request(ctx.app).get('/api/v1/health');
      expect(limited.status).toBe(429);
      expect(limited.body.error.code).toBe('RATE_LIMITED');
      expect(Number(limited.headers['retry-after'])).toBeGreaterThan(0);
    } finally {
      ctx.close();
    }
  });

  it('rate limits scan uploads separately and does not create a run when limited', async () => {
    const mock = createMockOsv();
    const ctx = createTestContext({ SCAN_RATE_LIMIT_MAX: '1' }, { vulntrace: { fetchImpl: mock.fetchImpl, retryDelayMs: 0 } });
    try {
      const account = await registerTestAccount(ctx.app, 'Analyst', 'Limited Org');
      const first = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify(LOCKFILE_V3) });
      expect(first.status).toBe(202);
      const second = await account.agent.post('/api/v1/scans').send({ filename: 'package-lock.json', content: JSON.stringify(LOCKFILE_V3) });
      expect(second.status).toBe(429);
      expect(second.body.error.code).toBe('RATE_LIMITED');
      const runs = ctx.db.prepare('SELECT COUNT(*) AS c FROM scan_runs').get() as { c: number };
      expect(runs.c).toBe(1);
      // Read routes are not affected by the upload limiter.
      expect((await account.agent.get('/api/v1/scans')).status).toBe(200);
    } finally {
      ctx.close();
    }
  });

  it('allows .csv in the upload policy and rejects binary content behind it', () => {
    const csv = Buffer.from('record_type,id\nuser,u1');
    const ok = validateUpload({ filename: 'access.csv', mimeType: 'text/csv', size: csv.length, content: csv });
    expect(ok.extension).toBe('.csv');
    expect(ok.contentHash).toHaveLength(64);
    const binary = Buffer.from([0x61, 0x00, 0x62]);
    expect(() => validateUpload({ filename: 'access.csv', mimeType: 'text/csv', size: binary.length, content: binary })).toThrow(/binary/i);
    const wrongMime = Buffer.from('a,b');
    expect(() => validateUpload({ filename: 'access.csv', mimeType: 'text/html', size: wrongMime.length, content: wrongMime })).toThrow(/MIME/i);
  });
});

describe('password hashing', () => {
  it('produces different hashes for the same password and verifies correctly', async () => {
    const a = await hashPassword('correct horse battery staple');
    const b = await hashPassword('correct horse battery staple');
    expect(a).not.toBe(b);
    expect(await verifyPassword('correct horse battery staple', a)).toBe(true);
    expect(await verifyPassword('wrong password value', a)).toBe(false);
    expect(await verifyPassword('anything', 'not-a-valid-hash')).toBe(false);
  });
});

describe('Gemini explanation provider', () => {
  const request = {
    findingId: 'fnd_1',
    title: 'CVE-2024-1234 in lodash',
    severity: 'high',
    verification: 'verified',
    riskExplanation: 'Score 60',
    evidence: [{ id: 'evd_1', title: 'OSV record', summary: 'Lodash 4.17.20 is affected.' }],
  };

  it('fails clearly when not configured and never fabricates a response', async () => {
    const provider = new GeminiExplanationProvider({ GEMINI_API_KEY: '', GEMINI_MODEL: 'gemini-2.5-flash' });
    expect(provider.isConfigured()).toBe(false);
    await expect(provider.explain(request)).rejects.toBeInstanceOf(AiNotConfiguredError);
  });

  it('flags an answer as ungrounded when the model cites evidence that was not supplied', async () => {
    const fakeFetch = (async () =>
      new Response(
        JSON.stringify({
          candidates: [{ content: { parts: [{ text: JSON.stringify({ text: 'Explanatory text', citedEvidenceIds: ['evd_1', 'evd_fake'] }) }] } }],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )) as unknown as typeof fetch;
    const provider = new GeminiExplanationProvider({ GEMINI_API_KEY: 'test-key', GEMINI_MODEL: 'gemini-2.5-flash' }, fakeFetch);
    const response = await provider.explain(request);
    expect(response.grounded).toBe(false);
    expect(response.citedEvidenceIds).toEqual(['evd_1']);
    expect(response.disclaimer.length).toBeGreaterThan(10);
  });

  it('discards a non-JSON answer instead of guessing', async () => {
    const fakeFetch = (async () =>
      new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: 'not json' }] } }] }), { status: 200 })) as unknown as typeof fetch;
    const provider = new GeminiExplanationProvider({ GEMINI_API_KEY: 'test-key', GEMINI_MODEL: 'gemini-2.5-flash' }, fakeFetch);
    await expect(provider.explain(request)).rejects.toBeInstanceOf(AiGroundingError);
  });
});
