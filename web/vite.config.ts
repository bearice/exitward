/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The console is served by internal/web (Go embed) at the site root ("/"),
// mounted via mux.Handle("/", web.Handler()) in internal/api/server.go.
// Relative asset URLs ("./assets/...") keep the build path-agnostic; hash
// routing (#/reviews?...) means the document is always "/".
export default defineConfig({
  base: './',
  plugins: [react()],
  build: {
    outDir: '../internal/web/dist',
    emptyOutDir: true,
    assetsDir: 'assets',
    sourcemap: false,
    // Strict CSP (script-src 'self'): never inline the module preload polyfill.
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
    css: false,
    restoreMocks: true,
  },
});
