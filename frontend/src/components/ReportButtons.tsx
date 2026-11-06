import { useState } from 'react';
import { downloadReport } from '../api/client';
import type { ReportFormat } from '../types/api';

const FORMATS: { format: ReportFormat; label: string }[] = [
  { format: 'pdf', label: 'PDF' },
  { format: 'md', label: 'Markdown' },
  { format: 'json', label: 'JSON' },
];

/** Download buttons for the three report formats. */
export function ReportButtons({ scanId }: { scanId: number }) {
  const [busy, setBusy] = useState<ReportFormat | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function handleDownload(format: ReportFormat) {
    setBusy(format);
    setError(null);
    try {
      await downloadReport(scanId, format);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Download failed.');
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="label mr-1">Download report</span>
        {FORMATS.map(({ format, label }) => (
          <button
            key={format}
            type="button"
            onClick={() => handleDownload(format)}
            disabled={busy !== null}
            className={`btn px-3 py-1.5 text-xs ${
              format === 'pdf'
                ? 'bg-white text-ink-950 hover:bg-slate-200'
                : 'border border-white/10 bg-white/[0.03] text-zinc-300 hover:border-white/25 hover:text-white'
            }`}
          >
            {busy === format ? 'Preparing…' : `${label} ↓`}
          </button>
        ))}
      </div>
      {error && <p className="text-xs text-rose-300">{error}</p>}
    </div>
  );
}
