import type { z } from 'zod';
import { validationFailed } from './errors.js';

/** Parse untrusted input with a Zod schema. Throws a 400 AppError with field details. */
export function parseInput<T>(schema: z.ZodType<T>, data: unknown, source: string): T {
  const result = schema.safeParse(data);
  if (!result.success) {
    throw validationFailed({
      source,
      issues: result.error.issues.map((issue) => ({
        path: issue.path.join('.'),
        message: issue.message,
        code: issue.code,
      })),
    });
  }
  return result.data;
}

/** Parse a positive integer query parameter with a default and an upper bound. */
export function parseLimit(value: unknown, fallback = 50, max = 200): number {
  if (value === undefined) return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1) return fallback;
  return Math.min(n, max);
}
