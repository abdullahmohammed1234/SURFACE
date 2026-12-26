import type { Response } from 'express';
import { z } from 'zod';
import type { MembershipRole } from '@surface/shared';
import type { Db } from '../db/database.js';
import { nowIso, transaction } from '../db/database.js';
import type { AppConfig } from '../config/env.js';
import { conflict, unauthenticated } from '../lib/errors.js';
import { newId, newSessionToken, sha256Hex, slugify } from '../lib/ids.js';
import { hashPassword, verifyPassword } from '../lib/password.js';
import { recordAudit } from '../audit/service.js';

export const emailSchema = z.email().max(320).transform((v) => v.trim().toLowerCase());
export const passwordSchema = z
  .string()
  .min(12, 'Password must have at least 12 characters.')
  .max(200, 'Password must have at most 200 characters.');

export const registerSchema = z.object({
  email: emailSchema,
  password: passwordSchema,
  displayName: z.string().trim().min(1).max(120),
  organizationName: z.string().trim().min(2).max(120),
});
export type RegisterInput = z.infer<typeof registerSchema>;

export const loginSchema = z.object({
  email: emailSchema,
  password: z.string().min(1).max(200),
});
export type LoginInput = z.infer<typeof loginSchema>;

export interface PublicUser {
  id: string;
  email: string;
  displayName: string;
  createdAt: string;
}

export interface PublicOrganization {
  id: string;
  name: string;
  slug: string;
}

export interface AuthResult {
  user: PublicUser;
  organization: PublicOrganization;
  role: MembershipRole;
}

export interface SessionResult extends AuthResult {
  token: string;
  expiresAt: string;
}

/** Create a session row and return the raw token (stored only as a hash). */
export function createSession(db: Db, config: AppConfig, userId: string, organizationId: string): { token: string; expiresAt: string } {
  const token = newSessionToken();
  const now = new Date();
  const expires = new Date(now.getTime() + config.SESSION_TTL_HOURS * 60 * 60 * 1000);
  db.prepare('INSERT INTO sessions (token_hash, user_id, organization_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)').run(
    sha256Hex(token),
    userId,
    organizationId,
    now.toISOString(),
    expires.toISOString(),
  );
  return { token, expiresAt: expires.toISOString() };
}

function uniqueSlug(db: Db, name: string): string {
  const base = slugify(name) || 'org';
  const exists = db.prepare('SELECT 1 AS x FROM organizations WHERE slug = ?');
  let candidate = base;
  let counter = 1;
  while (exists.get(candidate)) {
    counter += 1;
    candidate = `${base}-${counter}`;
  }
  return candidate;
}

export async function registerAccount(db: Db, config: AppConfig, input: RegisterInput): Promise<SessionResult> {
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(input.email);
  if (existing) throw conflict('An account with this email already exists.');

  const passwordHash = await hashPassword(input.password);
  const now = nowIso();

  const result = transaction(db, () => {
    const userId = newId('user');
    const organizationId = newId('organization');
    const slug = uniqueSlug(db, input.organizationName);
    db.prepare('INSERT INTO users (id, email, display_name, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)').run(
      userId,
      input.email,
      input.displayName,
      passwordHash,
      now,
      now,
    );
    db.prepare('INSERT INTO organizations (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)').run(
      organizationId,
      input.organizationName,
      slug,
      now,
      now,
    );
    db.prepare('INSERT INTO organization_members (organization_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)').run(
      organizationId,
      userId,
      'owner',
      now,
    );
    return {
      user: { id: userId, email: input.email, displayName: input.displayName, createdAt: now },
      organization: { id: organizationId, name: input.organizationName, slug },
      role: 'owner' as MembershipRole,
    };
  });

  const session = createSession(db, config, result.user.id, result.organization.id);
  recordAudit(db, {
    organizationId: result.organization.id,
    actorUserId: result.user.id,
    action: 'auth.register',
    resourceType: 'organization',
    resourceId: result.organization.id,
  });
  recordAudit(db, {
    organizationId: result.organization.id,
    actorUserId: result.user.id,
    action: 'auth.login',
    resourceType: 'session',
    resourceId: result.user.id,
  });
  return { ...result, ...session };
}

/** Verify credentials. Uses one generic error message for unknown email and wrong password. */
export async function login(db: Db, config: AppConfig, input: LoginInput, ip?: string): Promise<SessionResult> {
  const row = db
    .prepare(
      `SELECT u.id AS user_id, u.email, u.display_name, u.password_hash, u.created_at,
              m.organization_id, m.role
       FROM users u
       JOIN organization_members m ON m.user_id = u.id
       WHERE u.email = ? ORDER BY m.joined_at ASC LIMIT 1`,
    )
    .get(input.email) as
    | {
        user_id: string;
        email: string;
        display_name: string;
        password_hash: string;
        created_at: string;
        organization_id: string;
        role: MembershipRole;
      }
    | undefined;

  // Always run a hash check to keep timing similar for unknown accounts.
  const storedHash = row?.password_hash ?? 'scrypt$16384$8$1$AAAAAAAAAAAAAAAAAAAAAA==$' + 'A'.repeat(86);
  const valid = await verifyPassword(input.password, storedHash);
  if (!row || !valid) {
    recordAudit(db, {
      organizationId: row?.organization_id ?? null,
      actorUserId: row?.user_id ?? null,
      action: 'auth.login_failed',
      resourceType: 'session',
      ip: ip ?? null,
    });
    throw unauthenticated('Invalid email or password.');
  }

  const org = db.prepare('SELECT id, name, slug FROM organizations WHERE id = ?').get(row.organization_id) as {
    id: string;
    name: string;
    slug: string;
  };
  const session = createSession(db, config, row.user_id, row.organization_id);
  recordAudit(db, {
    organizationId: row.organization_id,
    actorUserId: row.user_id,
    action: 'auth.login',
    resourceType: 'session',
    resourceId: row.user_id,
    ip: ip ?? null,
  });
  return {
    user: { id: row.user_id, email: row.email, displayName: row.display_name, createdAt: row.created_at },
    organization: { id: org.id, name: org.name, slug: org.slug },
    role: row.role,
    ...session,
  };
}

export function logout(db: Db, token: string | undefined, auth: { userId: string; organizationId: string } | undefined): void {
  if (token) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256Hex(token));
  }
  if (auth) {
    recordAudit(db, {
      organizationId: auth.organizationId,
      actorUserId: auth.userId,
      action: 'auth.logout',
      resourceType: 'session',
      resourceId: auth.userId,
    });
  }
}

export function sessionCookieOptions(config: AppConfig): {
  httpOnly: true;
  sameSite: 'lax';
  secure: boolean;
  path: string;
  maxAge: number;
} {
  return {
    httpOnly: true,
    sameSite: 'lax',
    secure: config.COOKIE_SECURE,
    path: '/',
    maxAge: config.SESSION_TTL_HOURS * 60 * 60 * 1000,
  };
}

export function setSessionCookie(res: Response, config: AppConfig, token: string): void {
  res.cookie(config.SESSION_COOKIE_NAME, token, sessionCookieOptions(config));
}

export function clearSessionCookie(res: Response, config: AppConfig): void {
  res.clearCookie(config.SESSION_COOKIE_NAME, { httpOnly: true, sameSite: 'lax', secure: config.COOKIE_SECURE, path: '/' });
}
