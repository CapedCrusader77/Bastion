import { useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import type { Finding, Severity } from '../types/api';
import { SEVERITY_ORDER, severityRank, severityStyle } from '../lib/severity';
import { SeverityBadge } from './SeverityBadge';
import { FileTypeBadge } from './FileTypeBadge';
import { CheckCircle2 } from 'lucide-react';
import { EmptyState } from './States';

type SortKey = 'severity' | 'file' | 'rule';

interface Props {
  findings: Finding[];
  selectedId: number | null;
  onSelect: (finding: Finding) => void;
}

/** Filterable + sortable findings table. */
export function FindingsTable({ findings, selectedId, onSelect }: Props) {
  const [severityFilter, setSeverityFilter] = useState<Severity | 'ALL'>('ALL');
  const [fileFilter, setFileFilter] = useState<string>('ALL');
  const [search, setSearch] = useState('');
  const [sortKey, setSortKey] = useState<SortKey>('severity');

  const files = useMemo(
    () => Array.from(new Set(findings.map((finding) => finding.file_name))),
    [findings],
  );

  const visible = useMemo(() => {
    const term = search.trim().toLowerCase();
    const filtered = findings.filter((finding) => {
      if (severityFilter !== 'ALL' && finding.severity !== severityFilter) return false;
      if (fileFilter !== 'ALL' && finding.file_name !== fileFilter) return false;
      if (!term) return true;
      return (
        finding.title.toLowerCase().includes(term) ||
        finding.rule_id.toLowerCase().includes(term) ||
        finding.resource.toLowerCase().includes(term) ||
        finding.file_name.toLowerCase().includes(term)
      );
    });

    return filtered.sort((a, b) => {
      if (sortKey === 'severity') {
        const bySeverity = severityRank(a.severity) - severityRank(b.severity);
        if (bySeverity !== 0) return bySeverity;
        return a.file_name.localeCompare(b.file_name) || a.line_start - b.line_start;
      }
      if (sortKey === 'file') {
        return a.file_name.localeCompare(b.file_name) || a.line_start - b.line_start;
      }
      return a.rule_id.localeCompare(b.rule_id);
    });
  }, [findings, severityFilter, fileFilter, search, sortKey]);

  if (findings.length === 0) {
    return (
      <EmptyState
        icon={<CheckCircle2 className="h-7 w-7 text-emerald-400" />}
        title="No vulnerabilities found"
        description="The scanner did not report any issues for these files. Re-run the scan after your next infrastructure change."
      />
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter by severity">
        {(['ALL', ...SEVERITY_ORDER] as const).map((option) => {
          const count =
            option === 'ALL' ? findings.length : findings.filter((f) => f.severity === option).length;
          if (count === 0) return null;
          return (
            <button
              key={option}
              type="button"
              aria-pressed={severityFilter === option}
              onClick={() => setSeverityFilter(option)}
              className={`flex items-center gap-2 rounded-md border px-3 py-1.5 text-xs font-medium transition ${
                severityFilter === option
                  ? 'border-white/25 bg-white/[0.1] text-white'
                  : 'border-white/10 text-zinc-400 hover:border-white/25 hover:text-white'
              }`}
            >
              {option !== 'ALL' && (
                <span className={`h-1.5 w-1.5 rounded-full ${severityStyle(option).dot}`} />
              )}
              {option === 'ALL' ? 'All' : severityStyle(option).label}
              <span className="font-mono tabular-nums text-zinc-500">{count}</span>
            </button>
          );
        })}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <input
          type="search"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          placeholder="Search title, rule, resource…"
          className="min-w-[200px] flex-1 rounded-md border border-white/10 bg-ink-950 px-3 py-2 text-sm text-zinc-200 placeholder:text-zinc-600 focus:border-white/25 focus:outline-none"
          aria-label="Search findings"
        />

        <select
          value={fileFilter}
          onChange={(event) => setFileFilter(event.target.value)}
          className="max-w-[220px] rounded-md border border-white/10 bg-ink-950 px-3 py-2 text-sm text-zinc-200 focus:border-white/25 focus:outline-none"
          aria-label="Filter by file"
        >
          <option value="ALL">All files</option>
          {files.map((file) => (
            <option key={file} value={file}>
              {file}
            </option>
          ))}
        </select>

        <select
          value={sortKey}
          onChange={(event) => setSortKey(event.target.value as SortKey)}
          className="rounded-md border border-white/10 bg-ink-950 px-3 py-2 text-sm text-zinc-200 focus:border-white/25 focus:outline-none"
          aria-label="Sort findings"
        >
          <option value="severity">Sort: severity</option>
          <option value="file">Sort: file &amp; line</option>
          <option value="rule">Sort: rule id</option>
        </select>
      </div>

      <p className="text-[11px] text-zinc-500">
        Showing {visible.length} of {findings.length} findings
      </p>

      <div className="panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-white/5 text-[11px] uppercase tracking-wide text-zinc-500">
                <th className="px-4 py-3 font-semibold">Severity</th>
                <th className="px-4 py-3 font-semibold">Finding</th>
                <th className="px-4 py-3 font-semibold">File</th>
                <th className="px-4 py-3 font-semibold">Lines</th>
                <th className="px-4 py-3 font-semibold">Rule</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((finding) => (
                <motion.tr
                  key={finding.id}
                  layout="position"
                  onClick={() => onSelect(finding)}
                  className={`table-row ${
                    selectedId === finding.id ? 'bg-white/[0.05]' : ''
                  }`}
                >
                  <td className="px-4 py-3">
                    <SeverityBadge severity={finding.severity} />
                  </td>
                  <td className="max-w-[380px] px-4 py-3">
                    <button
                      type="button"
                      className="block max-w-full truncate text-left font-medium text-zinc-200"
                    >
                      {finding.title}
                    </button>
                    <p className="truncate text-[11px] text-zinc-500">
                      {finding.resource || 'resource not reported'}
                    </p>
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <FileTypeBadge fileType={finding.file_type} />
                      <span className="max-w-[160px] truncate text-xs text-zinc-400">
                        {finding.file_name}
                      </span>
                    </div>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-zinc-400">
                    {finding.line_start === finding.line_end
                      ? finding.line_start
                      : `${finding.line_start}–${finding.line_end}`}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] text-zinc-500">
                    {finding.rule_id}
                  </td>
                </motion.tr>
              ))}
              {visible.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-10 text-center text-sm text-zinc-500">
                    No findings match these filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
