import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import type { Express } from 'express';
import type { AppConfig } from './config/env.js';
import type { Db } from './db/database.js';
import { authenticate } from './middleware/auth.js';
import { createRateLimiter, errorHandler, mutationGuard, requestContext } from './middleware/security.js';
import { authRouter } from './routes/auth.js';
import { assetsRouter } from './routes/assets.js';
import { findingsRouter } from './routes/findings.js';
import { auditRouter } from './routes/audit.js';
import { p5Router } from './routes/p5.js';
import { capabilitiesRouter, healthRouter } from './routes/health.js';
import { scansRouter, SCAN_BODY_LIMIT } from './routes/scans.js';
import { riskRouter } from './routes/risk.js';
import { overviewRouter } from './routes/overview.js';
import { reportsRouter } from './routes/reports.js';
import { EngineRegistry } from './engines/registry.js';
import { VulntraceEngine } from './engines/vulntrace/engine.js';
import { VulntraceScanService } from './engines/vulntrace/service.js';
import type { ScanServiceOptions } from './engines/vulntrace/service.js';
import { PrivilegeEngine } from './engines/privilege/engine.js';
import { PrivilegeScanService } from './engines/privilege/service.js';
import type { PrivilegeServiceOptions } from './engines/privilege/service.js';
import { privilegeRouter } from './routes/privilege.js';
import { AttackmapEngine } from './engines/attackmap/engine.js';
import { AttackmapScanService } from './engines/attackmap/service.js';
import type { AttackmapServiceOptions } from './engines/attackmap/service.js';
import { attackmapRouter } from './routes/attackmap.js';
import { GhostprintEngine } from './engines/ghostprint/engine.js';
import { GhostprintScanService } from './engines/ghostprint/service.js';
import type { GhostprintServiceOptions } from './engines/ghostprint/service.js';
import { ghostprintRouter } from './routes/ghostprint.js';
import { GeminiExplanationProvider } from './ai/gemini.js';
import { SurfaceIntelligenceCore } from './core/intelligenceCore.js';
import { notFound } from './lib/errors.js';

export interface AppDependencies {
  db: Db;
  config: AppConfig;
  registry?: EngineRegistry;
  core?: SurfaceIntelligenceCore;
  /** VULNTRACE scan options, mainly for tests (injected OSV fetch). */
  vulntrace?: ScanServiceOptions;
  /** PRIVILEGE import options, mainly for tests. */
  privilege?: PrivilegeServiceOptions;
  /** ATTACKMAP import options, mainly for tests. */
  attackmap?: AttackmapServiceOptions;
  /** GHOSTPRINT import options, mainly for tests. */
  ghostprint?: GhostprintServiceOptions;
}

export function createDefaultRegistry(): EngineRegistry {
  const registry = new EngineRegistry();
  registry.register(new VulntraceEngine());
  registry.register(new PrivilegeEngine());
  registry.register(new AttackmapEngine());
  registry.register(new GhostprintEngine());
  return registry;
}

export function createApp(deps: AppDependencies): Express {
  const { db, config } = deps;
  const registry = deps.registry ?? createDefaultRegistry();
  const core = deps.core ?? new SurfaceIntelligenceCore(db);
  const scanService = new VulntraceScanService(db, config, core, deps.vulntrace ?? {});
  const privilegeService = new PrivilegeScanService(db, core, deps.privilege ?? {});
  const attackmapService = new AttackmapScanService(db, core, deps.attackmap ?? {});
  const ghostprintService = new GhostprintScanService(db, core, deps.ghostprint ?? {});
  const ai = new GeminiExplanationProvider(config);

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', false);

  app.use(requestContext(config));
  app.use(
    cors({
      origin: config.webOrigins,
      credentials: true,
      methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type'],
      exposedHeaders: ['Content-Disposition'],
    }),
  );
  // Manifests can be up to 2 MB, so the scan upload route has a larger body limit
  // than the default JSON parser. It must be registered before the global parser.
  app.use('/api/v1/scans', (req, res, next) => {
    if (req.method === 'POST') {
      express.json({ limit: SCAN_BODY_LIMIT })(req, res, next);
    } else {
      next();
    }
  });
  app.use(express.json({ limit: '256kb' }));
  app.use(cookieParser());
  app.use(mutationGuard(config));
  app.use(authenticate(db, config));

  const api = express.Router();
  // General API limiter protects every route; uploads have their own tighter limiter.
  api.use(createRateLimiter({ limit: config.API_RATE_LIMIT_MAX, windowMs: config.API_RATE_LIMIT_WINDOW_MS }));
  const scanLimiter = createRateLimiter({ limit: config.SCAN_RATE_LIMIT_MAX, windowMs: config.SCAN_RATE_LIMIT_WINDOW_MS });
  api.use('/scans', (req, res, next) => {
    if (req.method === 'POST') scanLimiter(req, res, next);
    else next();
  });
  api.use(healthRouter(db, config));
  api.use(capabilitiesRouter(registry, { provider: ai.provider, configured: ai.isConfigured() }));
  api.use(authRouter(db, config));
  api.use(assetsRouter(db));
  api.use(scansRouter(db, scanService, privilegeService, attackmapService, ghostprintService));
  api.use(privilegeRouter(db));
  api.use(attackmapRouter(db));
  api.use(ghostprintRouter(db));
  api.use(riskRouter(db));
  api.use(overviewRouter(db));
  api.use(reportsRouter(db, core));
  api.use(findingsRouter(db, core));
  api.use(auditRouter(db));
  api.use(p5Router(db, core));

  app.use('/api/v1', api);

  // Unknown API routes return a JSON 404 instead of the HTML default.
  app.use('/api', (_req, _res, next) => next(notFound('API route not found.')));

  app.use(errorHandler(config));
  return app;
}
