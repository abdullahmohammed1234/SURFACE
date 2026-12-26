import request from 'supertest';
import type { Express } from 'express';
import { createApp } from '../src/app.js';
import type { AppDependencies } from '../src/app.js';
import { openDatabase } from '../src/db/database.js';
import type { Db } from '../src/db/database.js';
import { parseEnv, toAppConfig } from '../src/config/env.js';
import type { ScanRunStatus } from '@surface/shared';

export interface TestContext {
  db: Db;
  app: Express;
  close: () => void;
}

export function createTestContext(
  envOverrides: Record<string, string> = {},
  deps: Partial<Omit<AppDependencies, 'db' | 'config'>> = {},
): TestContext {
  const db = openDatabase(':memory:');
  const config = toAppConfig(
    parseEnv({
      NODE_ENV: 'test',
      DATABASE_PATH: ':memory:',
      WEB_ORIGINS: 'http://localhost:5173',
      ...envOverrides,
    }),
  );
  const app = createApp({ ...deps, db, config });
  return { db, app, close: () => db.close() };
}

export interface TestAccount {
  agent: ReturnType<typeof request.agent>;
  userId: string;
  organizationId: string;
  email: string;
}

let counter = 0;

export async function registerTestAccount(app: Express, name = 'Test User', orgName = 'Test Org'): Promise<TestAccount> {
  counter += 1;
  const email = `user${counter}.${Date.now()}.${Math.floor(Math.random() * 1e6)}@example.com`;
  const agent = request.agent(app);
  const res = await agent.post('/api/v1/auth/register').send({
    email,
    password: 'correct horse battery staple',
    displayName: name,
    organizationName: `${orgName} ${counter}`,
  });
  if (res.status !== 201) {
    throw new Error(`Registration failed with ${res.status}: ${JSON.stringify(res.body)}`);
  }
  return {
    agent,
    userId: res.body.user.id as string,
    organizationId: res.body.organization.id as string,
    email,
  };
}

/** Poll a scan run until it leaves queued/running, or fail after the timeout. */
export async function waitForScan(db: Db, scanId: string, timeoutMs = 8000): Promise<ScanRunStatus> {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    const row = db.prepare('SELECT status FROM scan_runs WHERE id = ?').get(scanId) as { status: ScanRunStatus } | undefined;
    if (row && row.status !== 'queued' && row.status !== 'running') return row.status;
    await new Promise((resolve) => setTimeout(resolve, 15));
  }
  throw new Error(`Scan ${scanId} did not finish within ${timeoutMs} ms.`);
}
