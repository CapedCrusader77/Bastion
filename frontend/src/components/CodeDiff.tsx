import { useMemo, useState } from 'react';
import { motion } from 'framer-motion';
import type { FileType } from '../types/api';

interface Props {
  before: string;
  after: string;
  fileType: FileType;
  /** Called when the user copies the fix; used for the "Copied!" state. */
  onCopied?: () => void;
}

interface DiffLine {
  type: 'added' | 'removed' | 'context' | 'collapsed';
  text: string;
}

/** Context lines kept above/below a change before the run is collapsed. */
const CONTEXT_LINES = 3;

/**
 * Lightweight line diff (LCS) between the vulnerable and the fixed snippet.
 * Rendering only: the raw text is always used for copy, never HTML.
 */
function computeDiff(beforeLines: string[], afterLines: string[]): DiffLine[] {
  const n = beforeLines.length;
  const m = afterLines.length;
  const maxCells = 400_000; // keep the browser responsive on huge snippets
  if (n * m > maxCells) {
    return [
      ...beforeLines.map<DiffLine>((text) => ({ type: 'removed', text })),
      ...afterLines.map<DiffLine>((text) => ({ type: 'added', text })),
    ];
  }

  const lcs: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      lcs[i][j] =
        beforeLines[i] === afterLines[j] ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
    }
  }

  const diff: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (beforeLines[i] === afterLines[j]) {
      diff.push({ type: 'context', text: beforeLines[i] });
      i += 1;
      j += 1;
    } else if (lcs[i + 1][j] >= lcs[i][j + 1]) {
      diff.push({ type: 'removed', text: beforeLines[i] });
      i += 1;
    } else {
      diff.push({ type: 'added', text: afterLines[j] });
      j += 1;
    }
  }
  while (i < n) {
    diff.push({ type: 'removed', text: beforeLines[i] });
    i += 1;
  }
  while (j < m) {
    diff.push({ type: 'added', text: afterLines[j] });
    j += 1;
  }
  return diff;
}

const LINE_STYLES: Record<DiffLine['type'], string> = {
  added: 'bg-emerald-500/10 text-emerald-200',
  removed: 'bg-rose-500/10 text-rose-200',
  context: 'text-slate-400',
  collapsed: 'text-slate-600 italic',
};

/**
 * Copy text to the clipboard.
 *
 * The async Clipboard API is unavailable on plain-HTTP deployments (not a secure
 * context) and can be blocked by permissions, so we fall back to a hidden
 * textarea + execCommand and report honestly whether the copy happened.
 */
async function writeToClipboard(text: string): Promise<boolean> {
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // fall through to the legacy path
    }
  }
  try {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.top = '-1000px';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    const copied = document.execCommand('copy');
    area.remove();
    return copied;
  } catch {
    return false;
  }
}

const GUTTER: Record<DiffLine['type'], string> = {
  added: '+',
  removed: '-',
  context: ' ',
  collapsed: '⋯',
};

/**
 * Hide long unchanged runs (keeping `CONTEXT_LINES` around each change) so the
 * reader sees the actual modification instead of scrolling past boilerplate.
 */
function collapseContext(diff: DiffLine[]): DiffLine[] {
  const keep = new Set<number>();
  diff.forEach((line, index) => {
    if (line.type === 'context') return;
    for (let offset = -CONTEXT_LINES; offset <= CONTEXT_LINES; offset += 1) {
      keep.add(index + offset);
    }
  });

  const output: DiffLine[] = [];
  let hidden = 0;
  diff.forEach((line, index) => {
    if (line.type !== 'context' || keep.has(index)) {
      if (hidden > 0) {
        output.push({ type: 'collapsed', text: `${hidden} unchanged line${hidden > 1 ? 's' : ''}` });
        hidden = 0;
      }
      output.push(line);
    } else {
      hidden += 1;
    }
  });
  if (hidden > 0) {
    output.push({ type: 'collapsed', text: `${hidden} unchanged line${hidden > 1 ? 's' : ''}` });
  }
  return output;
}

export function CodeDiff({ before, after, fileType, onCopied }: Props) {
  const [view, setView] = useState<'diff' | 'split'>('diff');
  const [copied, setCopied] = useState(false);

  const diff = useMemo(
    () => collapseContext(computeDiff((before || '').split('\n'), (after || '').split('\n'))),
    [before, after],
  );

  async function copyFix() {
    const ok = await writeToClipboard(after);
    setCopied(ok);
    if (ok) {
      onCopied?.();
      window.setTimeout(() => setCopied(false), 2000);
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex rounded-lg border border-white/10 p-0.5 text-xs">
          {(['diff', 'split'] as const).map((option) => (
            <button
              key={option}
              type="button"
              onClick={() => setView(option)}
              className={`rounded-md px-3 py-1 font-semibold capitalize transition ${
                view === option ? 'bg-white/10 text-white' : 'text-zinc-500 hover:text-zinc-200'
              }`}
            >
              {option === 'diff' ? 'Diff' : 'Before / After'}
            </button>
          ))}
        </div>
        <button type="button" onClick={copyFix} className="btn-ghost !py-1.5 !text-xs">
          {copied ? '✓ Copied' : 'Copy fix'}
        </button>
      </div>

      {view === 'diff' ? (
        <div className="overflow-hidden rounded-xl border border-white/10 bg-ink-950">
          <div className="max-h-[520px] overflow-auto">
            <pre className="min-w-full p-0 text-[12px] leading-5">
              <code className="font-mono">
                {diff.map((line, index) => (
                  <div
                    key={`${index}-${line.type}`}
                    className={`flex gap-3 px-3 ${LINE_STYLES[line.type]}`}
                  >
                    <span className="select-none opacity-60">{GUTTER[line.type]}</span>
                    <span className="whitespace-pre-wrap break-words">
                      {line.text || ' '}
                    </span>
                  </div>
                ))}
              </code>
            </pre>
          </div>
        </div>
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          <CodePanel title="Before (vulnerable)" tone="before" code={before} fileType={fileType} />
          <CodePanel title="After (fixed)" tone="after" code={after} fileType={fileType} />
        </div>
      )}
    </div>
  );
}

function CodePanel({
  title,
  tone,
  code,
  fileType,
}: {
  title: string;
  tone: 'before' | 'after';
  code: string;
  fileType: FileType;
}) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18 }}
      className="overflow-hidden rounded-xl border border-white/10 bg-ink-950"
    >
      <div
        className={`flex items-center justify-between border-b border-white/5 px-3 py-2 text-[11px] font-semibold uppercase tracking-wide ${
          tone === 'before' ? 'text-rose-300' : 'text-emerald-300'
        }`}
      >
        {title}
        <span className="text-slate-500">{fileType}</span>
      </div>
      <div className="max-h-[320px] overflow-auto">
        <pre className="p-3 text-[12px] leading-5">
          <code className="font-mono whitespace-pre-wrap break-words text-slate-300">
            {code || '# (no code)'}
          </code>
        </pre>
      </div>
    </motion.div>
  );
}
