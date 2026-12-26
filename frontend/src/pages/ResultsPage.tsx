import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { motion } from 'framer-motion';
import { ApiError, getScan } from '../api/client';
import type { Finding, ScanDetail } from '../types/api';
import { formatDateTime } from '../lib/severity';
import { SummaryCards } from '../components/SummaryCards';
import { SeverityDonut } from '../components/SeverityDonut';
import { FindingsTable } from '../components/FindingsTable';
import { FindingPanel } from '../components/FindingPanel';
import { ReportButtons } from '../components/ReportButtons';
import { CardSkeleton, ErrorState, LoadingSkeleton } from '../components/States';

export function ResultsPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const id = Number(scanId);

  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);

  const load = useCallback(async () => {
    if (!Number.isFinite(id)) {
      setError('Invalid scan id.');
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      setScan(await getScan(id));
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : 'Could not load this scan.');
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    void load();
  }, [load]);

  const ruleCount = useMemo(
    () => (scan ? new Set(scan.findings.map((finding) => finding.rule_id)).size : 0),
    [scan],
  );

  if (loading) {
    return (
      <div className="space-y-5">
        <div className="skeleton h-8 w-64" />
        <CardSkeleton />
        <div className="grid gap-4 lg:grid-cols-3">
          <div className="skeleton h-[300px] rounded-lg lg:col-span-1" />
          <div className="skeleton h-[300px] rounded-lg lg:col-span-2" />
        </div>
        <LoadingSkeleton rows={5} />
      </div>
    );
  }

  if (error || !scan) {
    return (
      <ErrorState
        title="Scan not available"
        message={error ?? 'This scan does not exist (it may have been deleted).'}
        onRetry={load}
      />
    );
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <Link to="/scans" className="text-xs text-zinc-500 transition hover:text-white">
            ← Back to history
          </Link>
          <h1 className="mt-1 truncate text-[26px] font-semibold tracking-[-0.02em] text-white">
            {scan.label}
          </h1>
          <p className="mt-1 text-xs text-zinc-500">
            Scan #{scan.id} · {formatDateTime(scan.created_at)} · {scan.file_count} file
            {scan.file_count === 1 ? '' : 's'} · {ruleCount} distinct rule
            {ruleCount === 1 ? '' : 's'} · {scan.duration_ms} ms
          </p>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px]">
            <span
              className={`chip border ${
                scan.status === 'completed'
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : scan.status === 'failed'
                    ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                    : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
              }`}
            >
              {scan.status}
            </span>
            <span className="chip border border-white/10 bg-white/5 text-zinc-400">
              scanner: {scan.scanner_mode}
            </span>
            <span className="chip border border-white/10 bg-white/5 text-zinc-400">
              analysis: {scan.llm_mode}
            </span>
          </div>
          {scan.files.length > 0 && (
            <p className="mt-2 truncate text-[11px] text-zinc-600">
              Files: {scan.files.join(', ')}
            </p>
          )}
        </div>

        <div className="shrink-0">
          <ReportButtons scanId={scan.id} />
        </div>
      </header>

      {scan.scanner_mode === 'fallback' && (
        <p
          role="alert"
          className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs leading-relaxed text-amber-300"
        >
          The Checkov scanner service could not be used, so these results come from the built-in
          checks, which cover fewer rules. Scan again later for a full result.
        </p>
      )}

      {scan.status === 'failed' && scan.error_message && (
        <ErrorState title="This scan failed" message={scan.error_message} onRetry={load} />
      )}

      <SummaryCards counts={scan.severity} />

      <div className="grid gap-4 lg:grid-cols-3">
        <motion.div
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          className="lg:col-span-1"
        >
          <div className="panel h-full p-4">
            <h2 className="mb-2 text-sm font-semibold text-white">Severity distribution</h2>
            <SeverityDonut counts={scan.severity} />
            <ul className="mt-3 space-y-1.5">
              {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((severity) => {
                const value = scan.severity[severity.toLowerCase() as 'critical'];
                const pct = scan.severity.total
                  ? Math.round((value / scan.severity.total) * 100)
                  : 0;
                return (
                  <li key={severity} className="flex items-center justify-between text-xs">
                    <span className="text-zinc-400">{severity}</span>
                    <span className="font-mono text-zinc-300">
                      {value} <span className="text-zinc-600">({pct}%)</span>
                    </span>
                  </li>
                );
              })}
            </ul>
          </div>
        </motion.div>

        <section className="panel p-4 lg:col-span-2">
          <h2 className="mb-3 text-sm font-semibold text-white">Risk snapshot</h2>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-xl border border-white/5 bg-white/[0.02] p-3">
              <p className="label">Findings per file</p>
              <ul className="mt-2 space-y-1 text-xs">
                {scan.files.length === 0 && (
                  <li className="text-zinc-500">No findings in any file.</li>
                )}
                {scan.files.map((file) => {
                  const count = scan.findings.filter((f) => f.file_name === file).length;
                  return (
                    <li key={file} className="flex items-center justify-between gap-2">
                      <span className="truncate text-zinc-400">{file}</span>
                      <span className="font-mono text-zinc-300">{count}</span>
                    </li>
                  );
                })}
              </ul>
            </div>
            <div className="rounded-xl border border-white/5 bg-white/[0.02] p-3">
              <p className="label">Analysis provenance</p>
              <ul className="mt-2 space-y-1 text-xs">
                {(['llm', 'cache', 'fallback'] as const).map((source) => {
                  const count = scan.findings.filter((f) => f.explanation_source === source).length;
                  return (
                    <li key={source} className="flex items-center justify-between">
                      <span className="capitalize text-zinc-400">{source}</span>
                      <span className="font-mono text-zinc-300">{count}</span>
                    </li>
                  );
                })}
              </ul>
              {scan.llm_error && (
                <p className="mt-3 rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 font-mono text-[11px] leading-relaxed text-amber-300">
                  Gemini call failed — explanations fell back to the built-in knowledge base.
                  {' '}
                  <span className="text-amber-400/80">{scan.llm_error}</span>
                </p>
              )}
              <p className="mt-3 text-[11px] leading-relaxed text-zinc-500">
                Click any finding to read the explanation, the attack scenario and the suggested
                fix with a before/after diff.
              </p>
            </div>
          </div>
        </section>
      </div>

      <section className="space-y-3">
        <h2 className="text-sm font-semibold text-white">
          Findings <span className="text-zinc-500">({scan.findings.length})</span>
        </h2>
        <FindingsTable
          findings={scan.findings}
          selectedId={selected?.id ?? null}
          onSelect={setSelected}
        />
      </section>

      <FindingPanel finding={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
