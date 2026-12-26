import { loadDotEnvFiles, parseEnv, toAppConfig } from './config/env.js';
import { openDatabase } from './db/database.js';
import { recoverInterruptedScans } from './modules/vulntrace-repository.js';
import { createApp } from './app.js';

loadDotEnvFiles();
const config = toAppConfig(parseEnv());
const db = openDatabase(config.DATABASE_PATH);
const interrupted = recoverInterruptedScans(db);
if (interrupted > 0) console.log(`Marked ${interrupted} interrupted scan run(s) as failed.`);
const app = createApp({ db, config });

const server = app.listen(config.API_PORT, '127.0.0.1', () => {
  console.log(`SURFACE API listening on http://127.0.0.1:${config.API_PORT} (${config.NODE_ENV})`);
});

function shutdown(signal: string): void {
  console.log(`SURFACE API stopping (${signal})`);
  server.close(() => {
    try {
      db.close();
    } catch {
      // Database may already be closed.
    }
    process.exit(0);
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
