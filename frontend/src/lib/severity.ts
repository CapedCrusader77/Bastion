import type { Severity } from '../types/api';

export const SEVERITY_ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

export interface SeverityStyleInfo {
  label: string;
  bg: string;
  text: string;
  border: string;
  dot: string;
  hex: string;
}

const STYLES: Record<Severity, SeverityStyleInfo> = {
  CRITICAL: {
    label: 'Critical',
    bg: 'bg-rose-500/10',
    text: 'text-rose-400',
    border: 'border-rose-500/20',
    dot: 'bg-rose-500',
    hex: '#f43f5e',
  },
  HIGH: {
    label: 'High',
    bg: 'bg-amber-500/10',
    text: 'text-amber-400',
    border: 'border-amber-500/20',
    dot: 'bg-amber-500',
    hex: '#f59e0b',
  },
  MEDIUM: {
    label: 'Medium',
    bg: 'bg-sky-500/10',
    text: 'text-sky-400',
    border: 'border-sky-500/20',
    dot: 'bg-sky-500',
    hex: '#0ea5e9',
  },
  LOW: {
    label: 'Low',
    bg: 'bg-emerald-500/10',
    text: 'text-emerald-400',
    border: 'border-emerald-500/20',
    dot: 'bg-emerald-500',
    hex: '#10b981',
  },
  INFO: {
    label: 'Info',
    bg: 'bg-zinc-500/10',
    text: 'text-zinc-400',
    border: 'border-zinc-500/20',
    dot: 'bg-zinc-400',
    hex: '#71717a',
  },
};

export function severityStyle(severity: Severity | string): SeverityStyleInfo {
  const key = (severity || '').toUpperCase() as Severity;
  return STYLES[key] || STYLES.INFO;
}

export function severityRank(severity: Severity | string): number {
  const index = SEVERITY_ORDER.indexOf(severity as Severity);
  return index === -1 ? 99 : index;
}

/** SQLite drops the zone from stored UTC timestamps; read those as UTC, not local time. */
export function parseDate(isoString: string): Date {
  const zoned = /(Z|[+-]\d{2}:?\d{2})$/.test(isoString);
  return new Date(zoned ? isoString : `${isoString}Z`);
}

export function formatDateTime(isoString: string): string {
  try {
    const date = parseDate(isoString);
    if (isNaN(date.getTime())) return isoString;
    return new Intl.DateTimeFormat('en-US', {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
      hour12: true,
    }).format(date);
  } catch {
    return isoString;
  }
}

export function relativeTime(isoString: string): string {
  try {
    const date = parseDate(isoString);
    if (isNaN(date.getTime())) return isoString;
    const now = Date.now();
    const diffMs = now - date.getTime();
    if (diffMs < 0) return 'just now';
    const diffSec = Math.floor(diffMs / 1000);
    if (diffSec < 45) return 'just now';
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) return `${diffMin}m ago`;
    const diffHours = Math.floor(diffMin / 60);
    if (diffHours < 24) return `${diffHours}h ago`;
    const diffDays = Math.floor(diffHours / 24);
    if (diffDays === 1) return 'yesterday';
    if (diffDays < 30) return `${diffDays}d ago`;
    return formatDateTime(isoString);
  } catch {
    return isoString;
  }
}

