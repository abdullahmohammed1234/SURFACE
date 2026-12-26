import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { ID_PREFIX } from '@surface/shared';
import type { IdKind } from '@surface/shared';

/** Create a prefixed UUID identifier, for example `fnd_3f2c...`. */
export function newId(kind: IdKind): string {
  return `${ID_PREFIX[kind]}_${randomUUID()}`;
}

/** Create a random session token. Only its hash is stored. */
export function newSessionToken(): string {
  return randomBytes(32).toString('base64url');
}

export function sha256Hex(value: string | Buffer): string {
  return createHash('sha256').update(value).digest('hex');
}

/** URL-safe slug for organization names. */
export function slugify(input: string): string {
  return input
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}
