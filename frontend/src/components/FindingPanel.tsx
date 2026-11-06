import { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import type { Finding } from '../types/api';
import { SeverityBadge } from './SeverityBadge';
import { FileTypeBadge } from './FileTypeBadge';
import { CodeDiff } from './CodeDiff';

interface Props {
  finding: Finding | null;
  onClose: () => void;
}

const SOURCE_LABEL: Record<Finding['explanation_source'], string> = {
  llm: 'AI model',
  cache: 'Cached AI analysis',
  fallback: 'Rule-based analysis',
};

/**
 * Slide-over detail panel: plain-language explanation, attack scenario and a
 * before/after diff of the suggested fix. All model text is rendered as React
 * text nodes (never innerHTML), so model output cannot inject markup.
 */
export function FindingPanel({ finding, onClose }: Props) {
  const [copiedNotice, setCopiedNotice] = useState(false);

  useEffect(() => {
    if (!finding) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [finding, onClose]);

  useEffect(() => {
    setCopiedNotice(false);
  }, [finding?.id]);

  return (
    <AnimatePresence>
      {finding && (
        <>
          <motion.div
            key="backdrop"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            className="fixed inset-0 z-40 bg-ink-950/70 backdrop-blur-sm"
            aria-hidden="true"
          />
          <motion.aside
            key="panel"
            role="dialog"
            aria-modal="true"
            aria-label={`Details for ${finding.title}`}
            initial={{ x: '100%' }}
            animate={{ x: 0 }}
            exit={{ x: '100%' }}
            transition={{ type: 'tween', duration: 0.28, ease: [0.22, 1, 0.36, 1] }}
            className="fixed inset-y-0 right-0 z-50 flex w-full max-w-2xl flex-col border-l border-white/10 bg-ink-900 shadow-2xl"
          >
            <header className="flex items-start justify-between gap-4 border-b border-white/5 px-5 py-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={finding.severity} />
                  <FileTypeBadge fileType={finding.file_type} />
                  <span className="font-mono text-[11px] text-zinc-500">{finding.rule_id}</span>
                </div>
                <h2 className="mt-2 text-base font-semibold leading-snug text-white">
                  {finding.title}
                </h2>
                <p className="mt-1 truncate text-xs text-zinc-400">
                  {finding.file_name} · lines {finding.line_start}–{finding.line_end} ·{' '}
                  {finding.resource || 'resource not reported'}
                </p>
              </div>
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-white/10 px-2 py-1 text-sm text-zinc-400 transition hover:border-rose-400/40 hover:text-rose-300"
                aria-label="Close panel"
              >
                ✕
              </button>
            </header>

            <div className="flex-1 space-y-6 overflow-y-auto px-5 py-5">
              <section>
                <h3 className="label">What this means</h3>
                <p className="mt-2 text-sm leading-relaxed text-zinc-300">{finding.explanation}</p>
              </section>

              <section className="rounded-xl border border-rose-500/20 bg-rose-500/[0.06] p-4">
                <h3 className="label text-rose-300/80">How an attacker could use it</h3>
                <p className="mt-2 text-sm leading-relaxed text-zinc-300">
                  {finding.attack_scenario}
                </p>
              </section>

              <section>
                <h3 className="label">Suggested fix</h3>
                <div className="mt-2">
                  <CodeDiff
                    before={finding.original_code}
                    after={finding.fixed_code}
                    fileType={finding.file_type}
                    onCopied={() => setCopiedNotice(true)}
                  />
                </div>
              </section>

              <section>
                <h3 className="label">Why the fix works</h3>
                <p className="mt-2 text-sm leading-relaxed text-zinc-300">
                  {finding.fix_explanation}
                </p>
              </section>

              <p className="border-t border-white/5 pt-3 text-[11px] text-zinc-500">
                Explanation produced by: {SOURCE_LABEL[finding.explanation_source]}. Review the fix
                before applying it to production infrastructure.
              </p>
            </div>

            {copiedNotice && (
              <div className="border-t border-emerald-500/20 bg-emerald-500/10 px-5 py-2 text-center text-xs font-semibold text-emerald-300">
                Fixed code copied to the clipboard
              </div>
            )}
          </motion.aside>
        </>
      )}
    </AnimatePresence>
  );
}
