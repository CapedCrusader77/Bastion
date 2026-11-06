import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

// The dev server binds 0.0.0.0 and allows the sandbox preview host, and proxies
// /api + /health to the FastAPI backend so the browser only ever talks to one
// origin (no CORS needed during development, and no localhost calls from the page).
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const apiTarget = env.VITE_DEV_API_TARGET || 'http://127.0.0.1:8000';

  return {
    plugins: [react()],
    server: {
      host: '0.0.0.0',
      port: 5173,
      strictPort: true,
      allowedHosts: true,
      proxy: {
        '/api': { target: apiTarget, changeOrigin: true },
        '/health': { target: apiTarget, changeOrigin: true },
      },
    },
    preview: {
      host: '0.0.0.0',
      port: 4173,
      strictPort: true,
      allowedHosts: true,
    },
    build: {
      outDir: 'dist',
      sourcemap: false,
    },
  };
});
