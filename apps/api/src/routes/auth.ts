import { Router } from 'express';
import type { AppConfig } from '../config/env.js';
import type { Db } from '../db/database.js';
import { notFound } from '../lib/errors.js';
import { parseInput } from '../lib/validate.js';
import {
  clearSessionCookie,
  login,
  loginSchema,
  logout,
  registerAccount,
  registerSchema,
  setSessionCookie,
} from '../auth/service.js';
import { getAuth, requireAuth } from '../middleware/auth.js';
import { createRateLimiter } from '../middleware/security.js';

export function authRouter(db: Db, config: AppConfig): Router {
  const router = Router();
  const authLimiter = createRateLimiter({ limit: 30, windowMs: 10 * 60 * 1000 });

  router.post('/auth/register', authLimiter, async (req, res) => {
    const input = parseInput(registerSchema, req.body, 'body');
    const result = await registerAccount(db, config, input);
    setSessionCookie(res, config, result.token);
    res.status(201).json({ user: result.user, organization: result.organization, role: result.role });
  });

  router.post('/auth/login', authLimiter, async (req, res) => {
    const input = parseInput(loginSchema, req.body, 'body');
    const result = await login(db, config, input, req.ip);
    setSessionCookie(res, config, result.token);
    res.json({ user: result.user, organization: result.organization, role: result.role });
  });

  router.post('/auth/logout', (req, res) => {
    const token = (req.cookies as Record<string, string> | undefined)?.[config.SESSION_COOKIE_NAME];
    logout(db, token, req.auth ? { userId: req.auth.userId, organizationId: req.auth.organizationId } : undefined);
    clearSessionCookie(res, config);
    res.json({ ok: true });
  });

  router.get('/auth/me', requireAuth(), (req, res) => {
    const auth = getAuth(req);
    const org = db.prepare('SELECT id, name, slug, created_at, updated_at FROM organizations WHERE id = ?').get(auth.organizationId) as
      | { id: string; name: string; slug: string; created_at: string; updated_at: string }
      | undefined;
    if (!org) throw notFound('Organization workspace not found.');
    res.json({
      user: { id: auth.userId, email: auth.email, displayName: auth.displayName },
      organization: { id: org.id, name: org.name, slug: org.slug, createdAt: org.created_at, updatedAt: org.updated_at },
      role: auth.role,
    });
  });

  return router;
}
