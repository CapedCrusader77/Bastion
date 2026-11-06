/**
 * Typed API client.
 *
 * Base URL comes from `VITE_API_URL`. When it is not set we use a relative
 * base, which lets the Vite dev-server proxy (and a same-origin deployment)
 * route requests to FastAPI without any localhost calls from the browser.
 */
import type {
  HealthResponse,
  ReportFormat,
  ScanDetail,
  ScanListResponse,
  StatsResponse,
} from '../types/api';

const RAW_BASE = (import.meta.env.VITE_API_URL ?? '').trim();
const BASE_URL = RAW_BASE.replace(/\/+$/, '');

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId?: string;

  constructor(message: string, status: number, code = 'UNKNOWN', requestId?: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

function url(path: string): string {
  return `${BASE_URL}${path}`;
}

/** Parse a failed response into a typed ApiError (never throws on bad JSON). */
async function toApiError(response: Response): Promise<ApiError> {
  let message = `Request failed with status ${response.status}`;
  let code = 'HTTP_ERROR';
  let requestId: string | undefined;

  try {
    const body = await response.json();
    if (body?.error?.message) {
      message = String(body.error.message);
      code = String(body.error.code ?? code);
    }
    if (body?.request_id) requestId = String(body.request_id);
  } catch {
    // Non-JSON error body (proxy/network error) - keep the generic message.
  }
  return new ApiError(message, response.status, code, requestId);
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(url(path), init);
  } catch {
    throw new ApiError(
      'Cannot reach the API. Is the backend running on port 8000?',
      0,
      'NETWORK_ERROR',
    );
  }
  if (!response.ok) throw await toApiError(response);
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

// ------------------------------------------------------------------ endpoints
export async function uploadScan(
  files: File[],
  label?: string,
  apiKey?: string,
): Promise<ScanDetail> {
  const form = new FormData();
  files.forEach((file) => form.append('files', file, file.name));
  if (label?.trim()) form.append('label', label.trim());

  // No Content-Type header: the browser must set the multipart boundary itself.
  // When the user pasted a Gemini key in the UI it rides along as X-API-Key and
  // is used for this scan only (never stored server-side).
  const headers: Record<string, string> = {};
  if (apiKey) headers['X-API-Key'] = apiKey;

  return requestJson<ScanDetail>('/api/scans', { method: 'POST', body: form, headers });
}

export function getScans(page = 1, pageSize = 10): Promise<ScanListResponse> {
  return requestJson<ScanListResponse>(`/api/scans?page=${page}&page_size=${pageSize}`);
}

export function getScan(scanId: number): Promise<ScanDetail> {
  return requestJson<ScanDetail>(`/api/scans/${scanId}`);
}

export async function deleteScan(scanId: number): Promise<void> {
  await requestJson<void>(`/api/scans/${scanId}`, { method: 'DELETE' });
}

export function getStats(trendLimit = 20): Promise<StatsResponse> {
  return requestJson<StatsResponse>(`/api/stats?trend_limit=${trendLimit}`);
}

export function getHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>('/health');
}

/**
 * Download a report. The blob is created from the server response and the object
 * URL is revoked immediately, so nothing is left behind in the page.
 */
export async function downloadReport(scanId: number, format: ReportFormat): Promise<void> {
  const response = await fetch(url(`/api/scans/${scanId}/report?format=${format}`));
  if (!response.ok) throw await toApiError(response);

  const blob = await response.blob();

  // Prefer the server-provided file name, but sanitise it before using it.
  const disposition = response.headers.get('Content-Disposition') ?? '';
  const match = /filename="?([A-Za-z0-9._-]+)"?/.exec(disposition);
  const fallback = `scan-${scanId}-report.${format}`;
  const filename = match?.[1]?.replace(/[^A-Za-z0-9._-]/g, '') || fallback;

  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = filename;
  anchor.rel = 'noopener';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(objectUrl);
}

// --------------------------------------------------------------------- chat
export interface ChatTurn {
  role: 'user' | 'assistant';
  content: string;
}

export interface ChatReply {
  reply: string;
  model: string;
  scan_id: number | null;
}

/**
 * One turn of the Ask-AI sidebar. The Gemini key rides as X-API-Key for this
 * request only; chat history and messages are never persisted server-side.
 */
export async function askChat(options: {
  message: string;
  history: ChatTurn[];
  scanId?: number | null;
  apiKey?: string;
}): Promise<ChatReply> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (options.apiKey) headers['X-API-Key'] = options.apiKey;

  return requestJson<ChatReply>('/api/chat', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      message: options.message,
      history: options.history,
      scan_id: options.scanId ?? null,
    }),
  });
}

export const apiBaseUrl = BASE_URL || '(same origin)';
