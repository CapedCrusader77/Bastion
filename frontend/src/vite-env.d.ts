/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Base URL of the FastAPI backend. Leave empty to use the dev-server proxy. */
  readonly VITE_API_URL?: string;
  /** Dev-only proxy target for /api (defaults to http://127.0.0.1:8000). */
  readonly VITE_DEV_API_TARGET?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
