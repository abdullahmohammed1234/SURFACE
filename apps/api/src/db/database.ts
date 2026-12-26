import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';
import { runMigrations } from './migrations.js';

export type Db = DatabaseSync;

/**
 * Open a SQLite database and apply pending migrations. `:memory:` is supported
 * for tests. The API process is the only writer; SQLite in WAL mode is enough
 * for the MVP.
 */
export function openDatabase(databasePath: string): Db {
  let target = databasePath;
  if (databasePath !== ':memory:') {
    target = isAbsolute(databasePath) ? databasePath : resolve(process.cwd(), databasePath);
    mkdirSync(dirname(target), { recursive: true });
  }
  const db = new DatabaseSync(target);
  db.exec('PRAGMA foreign_keys = ON;');
  if (databasePath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
  }
  db.exec('PRAGMA busy_timeout = 5000;');
  runMigrations(db);
  return db;
}

const activeTransactions = new WeakSet<Db>();
let savepointCounter = 0;

/**
 * Run a function inside a transaction. Rolls back on throw. Nested calls use a
 * SQLite savepoint so a composite operation (for example triage plus path
 * reconciliation) is atomic as a whole.
 */
export function transaction<T>(db: Db, fn: () => T): T {
  if (activeTransactions.has(db)) {
    savepointCounter += 1;
    const name = `sp_${savepointCounter}`;
    db.exec(`SAVEPOINT ${name}`);
    try {
      const result = fn();
      db.exec(`RELEASE ${name}`);
      return result;
    } catch (error) {
      db.exec(`ROLLBACK TO ${name}`);
      db.exec(`RELEASE ${name}`);
      throw error;
    }
  }
  activeTransactions.add(db);
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  } finally {
    activeTransactions.delete(db);
  }
}

/**
 * Async variant of `transaction` for imports that await the Intelligence Core
 * inside one atomic unit. Nested calls also use a savepoint. The single SQLite
 * connection is only used by awaited microtasks here (no external I/O).
 */
export async function transactionAsync<T>(db: Db, fn: () => Promise<T>): Promise<T> {
  if (activeTransactions.has(db)) {
    savepointCounter += 1;
    const name = `sp_${savepointCounter}`;
    db.exec(`SAVEPOINT ${name}`);
    try {
      const result = await fn();
      db.exec(`RELEASE ${name}`);
      return result;
    } catch (error) {
      db.exec(`ROLLBACK TO ${name}`);
      db.exec(`RELEASE ${name}`);
      throw error;
    }
  }
  activeTransactions.add(db);
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = await fn();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  } finally {
    activeTransactions.delete(db);
  }
}

export function nowIso(): string {
  return new Date().toISOString();
}
