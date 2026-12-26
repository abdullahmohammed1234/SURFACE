import { defineConfig, devices } from '@playwright/test';

const API_PORT = 4100;
const WEB_PORT = 4173;
const MOCK_OSV_PORT = 4200;

export default defineConfig({
  testDir: './e2e',
  fullyParallel: true,
  // Scan/import jobs share one local API process. Two workers keep queue waits
  // deterministic on machines with many cores without lengthening the suite much.
  workers: 2,
  retries: 0,
  reporter: [['list']],
  use: {
    baseURL: `http://127.0.0.1:${WEB_PORT}`,
    trace: 'retain-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: [
    {
      // Local mock of the OSV.dev API so E2E tests never depend on the network.
      command: 'node e2e/mock-osv-server.mjs',
      url: `http://127.0.0.1:${MOCK_OSV_PORT}/health`,
      reuseExistingServer: false,
      timeout: 30_000,
    },
    {
      command:
        `cross-env API_PORT=${API_PORT} DATABASE_PATH=:memory: WEB_ORIGINS=http://127.0.0.1:${WEB_PORT} ` +
        `OSV_API_BASE_URL=http://127.0.0.1:${MOCK_OSV_PORT} npm run start -w @surface/api`,
      url: `http://127.0.0.1:${API_PORT}/api/v1/health`,
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command: `cross-env API_PROXY_TARGET=http://127.0.0.1:${API_PORT} npm run preview -w @surface/web -- --port ${WEB_PORT} --strictPort`,
      url: `http://127.0.0.1:${WEB_PORT}`,
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
