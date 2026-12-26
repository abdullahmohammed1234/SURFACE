import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts', 'tests/**/*.test.ts'],
    testTimeout: 15000,
    // The ATTACKMAP benchmark asserts real wall-clock latency. Uncapped file
    // parallelism lets 15+ test files compete for CPU and inflates the measured
    // analyzer time (3.5s under full parallelism, ~1.8-2.0s at two workers).
    // Two workers keep the suite fast without invalidating the timing check.
    maxWorkers: 2,
  },
});
