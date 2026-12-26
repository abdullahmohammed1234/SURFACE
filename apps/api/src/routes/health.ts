import { Router } from 'express';
import { RISK_ALGORITHM_VERSION } from '@surface/shared';
import type { AppConfig } from '../config/env.js';
import type { Db } from '../db/database.js';
import type { EngineRegistry } from '../engines/registry.js';

export function healthRouter(db: Db, config: AppConfig): Router {
  const router = Router();
  const startedAt = new Date().toISOString();

  router.get('/health', (_req, res) => {
    const databaseOk = isDatabaseReady(db);
    res.status(databaseOk ? 200 : 503).json({
      status: databaseOk ? 'ok' : 'degraded',
      service: 'surface-api',
      version: '0.1.0',
      environment: config.NODE_ENV,
      startedAt,
      time: new Date().toISOString(),
      database: { connected: databaseOk },
    });
  });

  return router;
}

function isDatabaseReady(db: Db): boolean {
  try {
    const row = db.prepare('SELECT value FROM schema_meta WHERE key = ?').get('schema_version') as { value: string } | undefined;
    return Boolean(row?.value);
  } catch {
    return false;
  }
}

export function capabilitiesRouter(registry: EngineRegistry, ai: { provider: string; configured: boolean }): Router {
  const router = Router();
  router.get('/capabilities', (_req, res) => {
    res.json({
      engines: registry.descriptors(),
      prioritization: { algorithmVersion: RISK_ALGORITHM_VERSION },
      ai: { provider: ai.provider, configured: ai.configured, explanationMode: 'evidence_grounded_only' },
    });
  });
  return router;
}
