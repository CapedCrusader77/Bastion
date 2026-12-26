import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { motion } from 'framer-motion';
import { FolderClock } from 'lucide-react';
import { ApiError, deleteScan, getScans, getStats } from '../api/client';
import type { ScanListResponse, ScanSummary, StatsResponse } from '../types/api';
import { formatDateTime, relativeTime, severityStyle } from '../lib/severity';
import { TrendChart } from '../components/TrendChart';
import { EmptyState, ErrorState, LoadingSkeleton } from '../components/States';

const PAGE_SIZE = 8;

export function HistoryPage() {
  const navigate = useNavigate();
  const [history, setHistory] = useState<ScanListResponse | null>(null);
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<number | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [historyResponse, statsResponse] = await Promise.all([
        getScans(page, PAGE_SIZE),
        getStats(20),
      ]);
      setHistory(historyResponse);
      setStats(statsResponse);
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : 'Could not load the scan history.');
    } finally {
      setLoading(false);
    }
  }, [page]);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleDelete(scan: ScanSummary) {
    const confirmed = window.confirm(
      `Delete scan #${scan.id} (${scan.label})? This removes its findings permanently.`,
    );
    if (!confirmed) return;
    setDeleting(scan.id);
    try {
      await deleteScan(scan.id);
      // If the current page becomes empty, step back one page.
      if (history && history.items.length === 1 && page > 1) setPage(page - 1);
      else await load();
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : 'Could not delete the scan.');
    } finally {
      setDeleting(null);
    }
  }

  if (loading && !history) {
    return (
      <div className="space-y-5">
        <div className="skeleton h-8 w-56" />
        <div className="skeleton h-[320px] rounded-lg" />
        <LoadingSkeleton rows={5} />
      </div>
    );
  }

  if (error && !history) {
    return <ErrorState message={error} onRetry={load} />;
  }

  const isEmpty = (history?.total ?? 0) === 0;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[26px] font-semibold tracking-[-0.02em] text-white">
            Scan history
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Every scan is stored in PostgreSQL so you can compare risk over time.
          </p>
        </div>
        <Link to="/" className="btn-primary text-xs">
          New scan
        </Link>
      </header>

      {error && <ErrorState message={error} onRetry={load} />}

      {stats && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {[
            { label: 'Scans', value: stats.totals.scans, tone: 'text-white' },
            { label: 'Findings', value: stats.totals.findings, tone: 'text-white' },
            { label: 'Critical', value: stats.totals.critical, tone: 'text-rose-300' },
            { label: 'High', value: stats.totals.high, tone: 'text-orange-300' },
          ].map((card, index) => (
            <motion.div
              key={card.label}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: index * 0.04 }}
              className="panel p-4"
            >
              <p className="label">{card.label}</p>
              <p className={`mt-1 text-2xl font-bold tabular-nums ${card.tone}`}>{card.value}</p>
            </motion.div>
          ))}
        </div>
      )}

      <section className="panel p-4 sm:p-5">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">Findings trend</h2>
          <span className="text-[11px] text-zinc-500">
            {stats ? `avg ${stats.totals.average_findings_per_scan} findings / scan` : ''}
          </span>
        </div>
        <TrendChart trend={stats?.trend ?? []} />
        {stats && stats.top_rules.length > 0 && (
          <div className="mt-4 border-t border-white/5 pt-3">
            <p className="label mb-2">Most frequent rules</p>
            <ul className="flex flex-wrap gap-2">
              {stats.top_rules.slice(0, 6).map((rule) => (
                <li
                  key={rule.rule_id}
                  className="flex items-center gap-2 rounded-lg border border-white/5 bg-white/[0.03] px-2.5 py-1.5 text-[11px]"
                >
                  <span className={`h-1.5 w-1.5 rounded-full ${severityStyle(rule.severity).dot}`} />
                  <span className="font-mono text-zinc-300">{rule.rule_id}</span>
                  <span className="text-zinc-500">×{rule.count}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {isEmpty ? (
        <EmptyState
          title="No scans yet"
          description="Upload your first Terraform or Kubernetes file to start building a history and a risk trend."
          icon={<FolderClock className="h-7 w-7 text-zinc-400" />}
          action={
            <Link to="/" className="btn-primary mt-2 text-xs">
              Upload files
            </Link>
          }
        />
      ) : (
        <section className="panel overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-white/5 text-[11px] uppercase tracking-wide text-zinc-500">
                  <th className="px-4 py-3 font-semibold">Scan</th>
                  <th className="px-4 py-3 font-semibold">When</th>
                  <th className="px-4 py-3 font-semibold">Files</th>
                  <th className="px-4 py-3 font-semibold">Severity mix</th>
                  <th className="px-4 py-3 font-semibold">Total</th>
                  <th className="px-4 py-3 text-right font-semibold">Actions</th>
                </tr>
              </thead>
              <tbody>
                {history?.items.map((scan) => (
                  <tr
                    key={scan.id}
                    className="table-row"
                    onClick={() => navigate(`/scans/${scan.id}`)}
                  >
                    <td className="max-w-[260px] px-4 py-3">
                      <p className="truncate font-medium text-zinc-200">{scan.label}</p>
                      <p className="text-[11px] text-zinc-500">
                        #{scan.id} · {scan.status} · {scan.duration_ms} ms
                      </p>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-zinc-400">
                      <span title={formatDateTime(scan.created_at)}>
                        {relativeTime(scan.created_at)}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-xs text-zinc-400">{scan.file_count}</td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <div className="flex items-center gap-1">
                        {(['critical', 'high', 'medium', 'low'] as const).map((level) => {
                          const count = scan[`${level}_count`];
                          if (!count) return null;
                          const style = severityStyle(level);
                          return (
                            <span key={level} className={`chip border ${style.bg} ${style.text} ${style.border}`}>
                              {count} {style.label}
                            </span>
                          );
                        })}
                        {scan.total_findings === 0 && (
                          <span className="chip border border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
                            clean
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-sm text-zinc-200">
                      {scan.total_findings}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={(event) => {
                          event.stopPropagation();
                          void handleDelete(scan);
                        }}
                        disabled={deleting === scan.id}
                        className="rounded-lg border border-white/10 px-2.5 py-1 text-[11px] font-semibold text-zinc-400 transition hover:border-rose-400/40 hover:text-rose-300"
                      >
                        {deleting === scan.id ? 'Deleting…' : 'Delete'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {history && history.pages > 1 && (
            <div className="flex items-center justify-between border-t border-white/5 px-4 py-3 text-xs">
              <span className="text-zinc-500">
                Page {history.page} of {history.pages} · {history.total} scans
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => setPage((current) => Math.max(1, current - 1))}
                  disabled={page === 1 || loading}
                  className="btn-ghost !px-3 !py-1 !text-xs"
                >
                  Previous
                </button>
                <button
                  type="button"
                  onClick={() => setPage((current) => Math.min(history.pages, current + 1))}
                  disabled={page >= history.pages || loading}
                  className="btn-ghost !px-3 !py-1 !text-xs"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
