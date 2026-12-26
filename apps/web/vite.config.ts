import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { fileURLToPath, URL } from 'node:url';

const apiTarget = process.env.API_PROXY_TARGET ?? 'http://127.0.0.1:4000';

const proxy = {
  '/api': {
    target: apiTarget,
    changeOrigin: true,
  },
};

// Content-Security-Policy for the built app. Scripts are bundled same-origin
// files; inline styles are needed for React style attributes and graph layout.
// connect-src allows the local API on any port (dev proxy uses the same origin).
const apiSources = 'http://127.0.0.1:* http://localhost:*';
const baseCsp = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self' data:",
  `connect-src 'self' ${apiSources}`,
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join('; ');
// The Vite dev server injects an inline React refresh preamble and uses a
// WebSocket for HMR, so the dev CSP allows inline scripts and ws:.
const devCsp = baseCsp
  .replace("script-src 'self'", "script-src 'self' 'unsafe-inline'")
  .replace(`connect-src 'self' ${apiSources}`, `connect-src 'self' ${apiSources} ws://127.0.0.1:* ws://localhost:*`);
const strictHeaders = {
  'Content-Security-Policy': baseCsp,
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
};

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy,
    headers: { ...strictHeaders, 'Content-Security-Policy': devCsp },
  },
  preview: {
    host: '127.0.0.1',
    port: 4173,
    proxy,
    headers: strictHeaders,
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./vitest.setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    css: true,
  },
});
