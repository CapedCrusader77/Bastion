import { useEffect, useState, type FormEvent } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Eye, EyeOff, KeyRound, ShieldCheck, X } from 'lucide-react';
import {
  clearApiKey,
  closeApiKeyModal,
  getApiKey,
  maskApiKey,
  setApiKey,
  useApiKey,
  useApiKeyModalOpen,
} from '../lib/apiKey';
import { ShimmerButton } from './magic/ShimmerButton';

const FREE_KEY_URL = 'https://aistudio.google.com/app/apikey';

/**
 * Shared dialog for pasting a free Gemini API key.
 *
 * Rendered once by the Layout; open/close state lives in ``lib/apiKey`` so the
 * header button and the upload page can both trigger it. The key never leaves
 * the browser except as the per-request X-API-Key header on scan uploads.
 */
export function ApiKeyModal() {
  const open = useApiKeyModalOpen();
  const savedKey = useApiKey();
  const [draft, setDraft] = useState('');
  const [visible, setVisible] = useState(false);
  const [justSaved, setJustSaved] = useState(false);

  // Sync the draft with the stored key each time the dialog opens.
  useEffect(() => {
    if (open) {
      setDraft(getApiKey());
      setVisible(false);
      setJustSaved(false);
    }
  }, [open]);

  // Escape closes; background scrolling is locked while open.
  useEffect(() => {
    if (!open) return undefined;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') closeApiKeyModal();
    };
    window.addEventListener('keydown', onKeyDown);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = previousOverflow;
    };
  }, [open]);

  function handleSave(event: FormEvent) {
    event.preventDefault();
    setApiKey(draft);
    setJustSaved(true);
  }

  function handleClear() {
    clearApiKey();
    setDraft('');
    setJustSaved(false);
  }

  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <motion.div
            className="absolute inset-0 bg-ink-950/80 backdrop-blur-sm"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.2 }}
            onClick={closeApiKeyModal}
            aria-hidden="true"
          />

          <motion.div
            role="dialog"
            aria-modal="true"
            aria-labelledby="api-key-dialog-title"
            className="relative w-full max-w-lg overflow-hidden rounded-lg border border-white/10 bg-ink-900 p-6 shadow-panel"
            initial={{ opacity: 0, scale: 0.96, y: 16 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: 16 }}
            transition={{ duration: 0.25, ease: [0.22, 1, 0.36, 1] }}
          >
            <button
              type="button"
              onClick={closeApiKeyModal}
              aria-label="Close"
              className="absolute right-3 top-3 z-20 rounded-lg p-1.5 text-zinc-500 transition hover:bg-white/5 hover:text-zinc-200"
            >
              <X className="h-4 w-4" />
            </button>

            <div className="relative z-10">
              <div className="flex items-center gap-2.5">
                <span className="flex h-9 w-9 items-center justify-center rounded-md border border-white/10 bg-white/[0.04] text-white">
                  <KeyRound className="h-4 w-4" />
                </span>
                <h2
                  id="api-key-dialog-title"
                  className="text-base font-semibold tracking-tight text-white"
                >
                  Gemini API key
                </h2>
              </div>

              <p className="mt-3 text-sm leading-relaxed text-zinc-400">
                Paste a free{' '}
                <a
                  href={FREE_KEY_URL}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="font-medium text-sky-400 underline-offset-2 hover:underline"
                >
                  Google AI Studio key
                </a>{' '}
                and every scan gets AI-written explanations, attack scenarios and
                fixed code from <span className="font-mono text-zinc-300">gemini-2.5-flash</span>.
                Without a key the app still works using the built-in rule knowledge base.
              </p>

              <form onSubmit={handleSave} className="mt-4 space-y-3">
                <div className="relative">
                  <label htmlFor="gemini-key" className="label">
                    API key
                  </label>
                  <input
                    id="gemini-key"
                    type={visible ? 'text' : 'password'}
                    value={draft}
                    onChange={(event) => setDraft(event.target.value)}
                    autoComplete="off"
                    spellCheck={false}
                    autoFocus
                    placeholder="AIza…"
                    className="mt-1.5 w-full rounded-md border border-white/10 bg-ink-950 px-3 py-2.5 pr-10 font-mono text-sm text-zinc-200 placeholder:text-zinc-600 focus:border-white/25 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setVisible((current) => !current)}
                    aria-label={visible ? 'Hide key' : 'Show key'}
                    className="absolute bottom-2.5 right-2.5 rounded-md p-1 text-zinc-500 transition hover:text-zinc-300"
                  >
                    {visible ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <ShimmerButton type="submit" variant="primary" disabled={!draft.trim()}>
                    {justSaved && savedKey ? 'Update key' : 'Save key'}
                  </ShimmerButton>
                  {savedKey && (
                    <button type="button" onClick={handleClear} className="btn-ghost !py-2 text-xs">
                      Clear key
                    </button>
                  )}
                  <span className="ml-auto font-mono text-[11px] text-zinc-500">
                    {savedKey ? maskApiKey(savedKey) : 'no key saved'}
                  </span>
                </div>
              </form>

              <ul className="mt-4 space-y-1.5 border-t border-white/5 pt-4 text-[11px] leading-relaxed text-zinc-500">
                <li className="flex gap-2">
                  <ShieldCheck className="mt-px h-3.5 w-3.5 shrink-0 text-emerald-400/80" />
                  Stored only in this browser tab and cleared when you close it.
                </li>
                <li className="flex gap-2">
                  <ShieldCheck className="mt-px h-3.5 w-3.5 shrink-0 text-emerald-400/80" />
                  Sent only with your scan requests — never saved to the server,
                  database or logs.
                </li>
                <li className="flex gap-2">
                  <ShieldCheck className="mt-px h-3.5 w-3.5 shrink-0 text-emerald-400/80" />
                  Free tier: ~15 requests/min — large scans may take a little
                  longer while your key is active.
                </li>
              </ul>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
