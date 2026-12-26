import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { z } from 'zod';

const booleanFromString = z
  .string()
  .optional()
  .transform((v) => (v ?? '').toLowerCase() === 'true');

export const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  API_PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  DATABASE_PATH: z.string().min(1).default('../../data/surface.sqlite'),
  SESSION_COOKIE_NAME: z.string().min(1).max(64).default('surface_session'),
  SESSION_TTL_HOURS: z.coerce.number().int().min(1).max(720).default(12),
  COOKIE_SECURE: booleanFromString,
  /** Send Strict-Transport-Security only when HTTPS is in use (production or COOKIE_SECURE). */
  HSTS_ENABLED: booleanFromString,
  /** General API rate limit per client IP. */
  API_RATE_LIMIT_MAX: z.coerce.number().int().min(1).max(100000).default(1200),
  API_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1000).max(3600000).default(60000),
  /** Upload (scan/import) rate limit per client IP. */
  SCAN_RATE_LIMIT_MAX: z.coerce.number().int().min(1).max(10000).default(60),
  SCAN_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1000).max(86400000).default(600000),
  WEB_ORIGINS: z.string().default('http://localhost:5173,http://127.0.0.1:5173'),
  GEMINI_API_KEY: z.string().optional().default(''),
  GEMINI_MODEL: z.string().default('gemini-2.5-flash'),
  OSV_API_BASE_URL: z.string().default('https://api.osv.dev'),
  OSV_TIMEOUT_MS: z.coerce.number().int().min(500).max(60000).default(8000),
  OSV_MAX_RECORDS: z.coerce.number().int().min(1).max(2000).default(500),
  NVD_API_KEY: z.string().optional().default(''),
});

export type Env = z.infer<typeof envSchema>;

/** Load `.env` files when present. Values already set in the process win. */
export function loadDotEnvFiles(cwd = process.cwd()): void {
  const candidates = [resolve(cwd, '.env'), resolve(cwd, '../../.env')];
  const loaded = new Set<string>();
  for (const file of candidates) {
    if (loaded.has(file) || !existsSync(file)) continue;
    try {
      process.loadEnvFile(file);
      loaded.add(file);
    } catch {
      // Ignore unreadable env files; defaults still apply.
    }
  }
}

export function parseEnv(source: NodeJS.ProcessEnv = process.env): Env {
  const result = envSchema.safeParse(source);
  if (!result.success) {
    const issues = result.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`Invalid environment configuration: ${issues}`);
  }
  return result.data;
}

export interface AppConfig extends Env {
  webOrigins: string[];
  isProduction: boolean;
}

export function toAppConfig(env: Env): AppConfig {
  return {
    ...env,
    webOrigins: env.WEB_ORIGINS.split(',')
      .map((o) => o.trim())
      .filter(Boolean),
    isProduction: env.NODE_ENV === 'production',
  };
}
