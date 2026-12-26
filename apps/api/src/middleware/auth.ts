import type { NextFunction, Request, Response } from 'express';
import type { MembershipRole } from '@surface/shared';
import type { Db } from '../db/database.js';
import type { AppConfig } from '../config/env.js';
import { forbidden, unauthenticated } from '../lib/errors.js';
import { sha256Hex } from '../lib/ids.js';
import { roleHasPermission } from '../auth/permissions.js';
import type { PermissionKey } from '../auth/permissions.js';
import type { AuthContext } from '../types/express.js';

interface SessionRow {
  token_hash: string;
  user_id: string;
  organization_id: string;
  expires_at: string;
  email: string;
  display_name: string;
  role: MembershipRole;
}

/**
 * Resolve the session cookie to an AuthContext. The session row is joined with
 * the organization membership so every request carries exactly one organization.
 */
export function authenticate(db: Db, config: AppConfig) {
  const stmt = db.prepare(`
    SELECT s.token_hash, s.user_id, s.organization_id, s.expires_at,
           u.email, u.display_name, m.role
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    JOIN organization_members m ON m.user_id = s.user_id AND m.organization_id = s.organization_id
    WHERE s.token_hash = ?
  `);
  return (req: Request, _res: Response, next: NextFunction): void => {
    const token = (req.cookies as Record<string, string> | undefined)?.[config.SESSION_COOKIE_NAME];
    if (!token) {
      next();
      return;
    }
    const row = stmt.get(sha256Hex(token)) as SessionRow | undefined;
    if (!row) {
      next();
      return;
    }
    if (new Date(row.expires_at).getTime() <= Date.now()) {
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(row.token_hash);
      next();
      return;
    }
    const auth: AuthContext = {
      userId: row.user_id,
      email: row.email,
      displayName: row.display_name,
      organizationId: row.organization_id,
      role: row.role,
    };
    req.auth = auth;
    next();
  };
}

export function requireAuth() {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.auth) {
      next(unauthenticated());
      return;
    }
    next();
  };
}

export function requirePermission(permission: PermissionKey) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.auth) {
      next(unauthenticated());
      return;
    }
    if (!roleHasPermission(req.auth.role, permission)) {
      next(forbidden(`Your workspace role "${req.auth.role}" does not grant ${permission}.`));
      return;
    }
    next();
  };
}

/** Helper for handlers that run after requireAuth. */
export function getAuth(req: Request): AuthContext {
  if (!req.auth) throw unauthenticated();
  return req.auth;
}
