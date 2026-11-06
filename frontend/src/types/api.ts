// Typed mirror of the backend contract (app/schemas). Keep in sync with the API.

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type FileType = 'terraform' | 'kubernetes';
export type ScanStatus = 'processing' | 'completed' | 'failed';
export type ExplanationSource = 'llm' | 'cache' | 'fallback';

export interface Finding {
  id: number;
  file_name: string;
  file_type: FileType;
  line_start: number;
  line_end: number;
  severity: Severity;
  rule_id: string;
  title: string;
  resource: string;
  /** The vulnerable snippet (same value as original_code). */
  code_snippet: string;
  original_code: string;
  explanation: string;
  attack_scenario: string;
  fixed_code: string;
  fix_explanation: string;
  explanation_source: ExplanationSource;
  created_at: string;
}

export interface SeverityBreakdown {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

export interface ScanSummary {
  id: number;
  label: string;
  status: ScanStatus;
  file_count: number;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  scanner_mode: string;
  llm_mode: string;
  duration_ms: number;
  error_message: string | null;
  llm_error: string | null;
  created_at: string;
  completed_at: string | null;
  severity: SeverityBreakdown;
}

export interface ScanDetail extends ScanSummary {
  findings: Finding[];
  files: string[];
}

export interface ScanListResponse {
  items: ScanSummary[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface TrendPoint {
  scan_id: number;
  created_at: string;
  label: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

export interface RuleCount {
  rule_id: string;
  title: string;
  severity: Severity;
  count: number;
}

export interface StatsTotals {
  scans: number;
  findings: number;
  files_scanned: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  average_findings_per_scan: number;
}

export interface StatsResponse {
  totals: StatsTotals;
  severity: Record<Severity, number>;
  trend: TrendPoint[];
  top_rules: RuleCount[];
}

export interface HealthResponse {
  status: string;
  database: string;
  scanner_mode: string;
  llm: string;
  version: string;
}

export type ReportFormat = 'pdf' | 'md' | 'json';

/** Shape of the API error envelope. */
export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    details?: Record<string, unknown>;
  };
  request_id?: string;
}
