import type { NextFunction, Request, Response } from 'express';
import { randomUUID } from 'node:crypto';
import type { RequestHandler } from 'express';
import type { AppConfig } from '../config/env.js';
import { AppError } from '../lib/errors.js';

/**
 * API Content-Security-Policy. The API only returns JSON, files and Markdown,
 * so nothing may be loaded or framed by a browser.
 */
export const API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/**
 * Add a request id and security headers to every API response. HSTS is only sent
 * when the operator enables it and the deployment is HTTPS-compatible
 * (production or COOKIE_SECURE), so plain-HTTP local setups are not pinned.
 */
export function requestContext(config?: Pick<AppConfig, 'HSTS_ENABLED' | 'COOKIE_SECURE' | 'isProduction'>): RequestHandler {
  const httpsCompatible = Boolean(config && (config.COOKIE_SECURE || config.isProduction));
  return (req: Request, res: Response, next: NextFunction) => {
    req.requestId = randomUUID();
    res.setHeader('X-Request-Id', req.requestId);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', API_CSP);
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-site');
    res.setHeader('Cache-Control', 'no-store');
    if (config?.HSTS_ENABLED && httpsCompatible) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    res.removeHeader('X-Powered-By');
    next();
  };
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Defense in depth for cookie-based sessions:
 * - State-changing requests must use `application/json`. Simple cross-site
 *   HTML forms cannot send that content type, which blocks classic CSRF.
 * - When a browser sends an Origin header, it must be an allowed origin.
 */
export function mutationGuard(config: AppConfig): RequestHandler {
  return (req: Request, _res: Response, next: NextFunction) => {
    if (SAFE_METHODS.has(req.method)) {
      next();
      return;
    }
    const origin = req.headers.origin;
    if (origin && !config.webOrigins.includes(origin)) {
      next(new AppError(403, 'FORBIDDEN', 'Request origin is not allowed.'));
      return;
    }
    const contentType = req.headers['content-type'] ?? '';
    if (!contentType.toLowerCase().includes('application/json')) {
      next(new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', 'State-changing requests must use Content-Type: application/json.'));
      return;
    }
    next();
  };
}

export function errorHandler(config: AppConfig): (err: unknown, req: Request, res: Response, _next: NextFunction) => void {
  return (err: unknown, req: Request, res: Response, _next: NextFunction) => {
    if (res.headersSent) {
      res.end();
      return;
    }
    if (err instanceof AppError) {
      res.status(err.status).json({
        error: {
          code: err.code,
          message: err.message,
          details: err.details ?? undefined,
          requestId: req.requestId,
        },
      });
      return;
    }
    // Body parser errors carry a status and `type`.
    const bodyError = err as { status?: number; type?: string };
    if (bodyError?.type === 'entity.too.large' || bodyError?.status === 413) {
      res.status(413).json({
        error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body is too large.', requestId: req.requestId },
      });
      return;
    }
    if (bodyError?.status === 400 && bodyError?.type === 'entity.parse.failed') {
      res.status(400).json({
        error: { code: 'BAD_REQUEST', message: 'Request body is not valid JSON.', requestId: req.requestId },
      });
      return;
    }
    if (!config.isProduction) {
      console.error(`[${req.requestId}] Unhandled error:`, err);
    } else {
      console.error(`[${req.requestId}] Unhandled error.`);
    }
    res.status(500).json({
      error: { code: 'INTERNAL', message: 'An unexpected error occurred.', requestId: req.requestId },
    });
  };
}

/**
 * Small fixed-window rate limiter keyed by client IP. Used for authentication,
 * the general API surface and uploads. State is in memory and bounded: when the
 * map grows past 5000 entries, expired windows are removed.
 */
export function createRateLimiter(options: { limit: number; windowMs: number }) {
  const hits = new Map<string, { count: number; resetAt: number }>();
  return function rateLimit(req: Request, res: Response, next: NextFunction): void {
    const key = req.ip ?? 'unknown';
    const now = Date.now();
    if (hits.size > 5000) {
      for (const [entryKey, entryValue] of hits) {
        if (entryValue.resetAt <= now) hits.delete(entryKey);
      }
    }
    const entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      hits.set(key, { count: 1, resetAt: now + options.windowMs });
      next();
      return;
    }
    entry.count += 1;
    if (entry.count > options.limit) {
      res.setHeader('Retry-After', String(Math.max(1, Math.ceil((entry.resetAt - now) / 1000))));
      next(new AppError(429, 'RATE_LIMITED', 'Too many requests. Try again later.'));
      return;
    }
    next();
  };
}
