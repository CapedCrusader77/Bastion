import { useEffect, useMemo, useRef, useState, type FormEvent, type KeyboardEvent } from 'react';
import { useLocation } from 'react-router-dom';
import { AnimatePresence, motion } from 'framer-motion';
import { KeyRound, MessageSquare, Send, X } from 'lucide-react';
import { ApiError, askChat, type ChatTurn } from '../api/client';
import { getApiKey, openApiKeyModal, useApiKey } from '../lib/apiKey';
import {
  clearChat,
  pushChatMessage,
  setChatOpen,
  useChat,
} from '../lib/chat';

const SUGGESTIONS = [
  'Explain the critical findings',
  'How do I fix the riskiest issue?',
  'Prioritise what to fix first',
  'What does this scan miss?',
];

const HISTORY_LIMIT = 8;

/**
 * Docked AI chat panel (VS Code / Antigravity style): thread on top, composer
 * at the bottom, optional scan context from the route. The panel itself is
 * always mounted — hidden off-canvas when closed — so the thread survives
 * navigation within the tab.
 */
export function ChatSidebar() {
  const { open, messages } = useChat();
  const apiKey = useApiKey();
  const location = useLocation();
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  // Scan context: /scans/:id routes ground answers in that scan's findings.
  const scanId = useMemo(() => {
    const match = location.pathname.match(/^\/scans\/(\d+)$/);
    return match ? Number(match[1]) : null;
  }, [location.pathname]);

  useEffect(() => {
    const node = scrollRef.current;
    if (node) node.scrollTop = node.scrollHeight;
  }, [messages, busy, open]);

  useEffect(() => {
    if (open) textareaRef.current?.focus();
  }, [open]);

  async function send(override?: string) {
    const content = (override ?? input).trim();
    if (!content || busy) return;
    if (!getApiKey()) {
      openApiKeyModal();
      return;
    }

    setInput('');
    setError(null);
    pushChatMessage('user', content);
    setBusy(true);

    const history: ChatTurn[] = messages
      .slice(-HISTORY_LIMIT)
      .map((entry) => ({ role: entry.role, content: entry.content }));

    try {
      const result = await askChat({
        message: content,
        history,
        scanId,
        apiKey: getApiKey(),
      });
      pushChatMessage('assistant', result.reply);
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : 'The assistant could not be reached. Is the backend running?',
      );
    } finally {
      setBusy(false);
      textareaRef.current?.focus();
    }
  }

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    void send();
  }

  function handleKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      void send();
    }
  }

  return (
    <aside
      aria-label="AI chat"
      aria-hidden={!open}
      className={`fixed right-0 top-0 z-40 flex h-full w-full max-w-[400px] flex-col
        border-l border-white/[0.08] bg-ink-900 shadow-panel
        transition-transform duration-300 ease-out
        ${open ? 'translate-x-0' : 'invisible translate-x-full'}`}
    >
      {/* Header */}
      <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] px-4 py-3">
        <div className="flex min-w-0 items-center gap-2">
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-white/10 bg-white/[0.04] text-white">
            <MessageSquare className="h-3.5 w-3.5" aria-hidden="true" />
          </span>
          <div className="min-w-0 leading-tight">
            <p className="truncate text-sm font-semibold text-white">Ask AI</p>
            <p className="font-mono text-[10px] uppercase tracking-wider text-zinc-600">
              gemini assistant
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {messages.length > 0 && (
            <button
              type="button"
              onClick={clearChat}
              className="rounded-md px-2 py-1 font-mono text-[10px] uppercase tracking-wider text-zinc-500 transition hover:text-zinc-200"
            >
              Clear
            </button>
          )}
          <button
            type="button"
            onClick={() => setChatOpen(false)}
            aria-label="Close chat"
            className="rounded-md p-1.5 text-zinc-500 transition hover:bg-white/5 hover:text-zinc-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Thread */}
      <div ref={scrollRef} className="flex-1 space-y-4 overflow-y-auto px-4 py-4">
        {messages.length === 0 && !busy && (
          <div className="space-y-3">
            <p className="text-sm leading-relaxed text-zinc-400">
              Ask anything about your infrastructure, a finding on this page, or how to
              fix it. Answers are grounded in the scan when one is open.
            </p>
            <div className="space-y-1.5">
              <p className="label">Try</p>
              {SUGGESTIONS.map((suggestion) => (
                <button
                  key={suggestion}
                  type="button"
                  onClick={() => void send(suggestion)}
                  className="block w-full rounded-md border border-white/[0.08] bg-white/[0.02] px-3 py-2 text-left text-[13px] text-zinc-300 transition hover:border-white/20 hover:bg-white/[0.05] hover:text-white"
                >
                  {suggestion}
                </button>
              ))}
            </div>
          </div>
        )}

        <AnimatePresence initial={false}>
          {messages.map((entry) => (
            <motion.div
              key={entry.id}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.18 }}
              className={entry.role === 'user' ? 'flex justify-end' : 'flex justify-start'}
            >
              {entry.role === 'user' ? (
                <div className="max-w-[85%] whitespace-pre-wrap break-words rounded-md bg-white px-3 py-2 text-sm leading-relaxed text-ink-950">
                  {entry.content}
                </div>
              ) : (
                <div className="max-w-[92%] break-words rounded-md border border-white/[0.08] bg-ink-800 px-3 py-2 text-sm leading-relaxed text-zinc-300">
                  <span className="label mb-1 block">Gemini</span>
                  <ReplyBody content={entry.content} />
                </div>
              )}
            </motion.div>
          ))}
        </AnimatePresence>

        {busy && (
          <div className="flex justify-start">
            <div className="rounded-md border border-white/[0.08] bg-ink-800 px-3 py-2 text-sm text-zinc-500">
              <span className="label mb-1 block">Gemini</span>
              <span className="inline-flex items-center gap-1">
                Thinking
                <motion.span
                  animate={{ opacity: [0.3, 1, 0.3] }}
                  transition={{ duration: 1.1, repeat: Infinity }}
                >
                  …
                </motion.span>
              </span>
            </div>
          </div>
        )}

        {error && (
          <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[12px] leading-relaxed text-amber-300">
            {error}
          </div>
        )}
      </div>

      {/* Composer */}
      <div className="border-t border-white/[0.08] p-3">
        {!apiKey ? (
          <div className="space-y-2 rounded-md border border-dashed border-white/15 bg-white/[0.02] p-3">
            <p className="text-[12px] leading-relaxed text-zinc-400">
              The assistant runs on your Gemini key — it stays in this tab and is sent
              only with each message.
            </p>
            <button
              type="button"
              onClick={openApiKeyModal}
              className="btn-primary !py-1.5 !text-xs"
            >
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              Add AI key
            </button>
          </div>
        ) : (
          <form onSubmit={handleSubmit}>
            <textarea
              ref={textareaRef}
              value={input}
              onChange={(event) => setInput(event.target.value)}
              onKeyDown={handleKeyDown}
              rows={2}
              maxLength={4000}
              placeholder="Ask Gemini about your infrastructure…"
              aria-label="Message Gemini"
              className="w-full resize-none rounded-md border border-white/10 bg-ink-950 px-3 py-2 text-sm text-zinc-200 placeholder:text-zinc-600 focus:border-white/25 focus:outline-none"
            />
            <div className="mt-2 flex items-center justify-between gap-2">
              <span className="label truncate">
                {scanId ? `context: scan #${scanId}` : 'no scan context'}
              </span>
              <button
                type="submit"
                disabled={busy || !input.trim()}
                className="btn-primary !px-3 !py-1.5 !text-xs"
              >
                <Send className="h-3.5 w-3.5" aria-hidden="true" />
                Send
              </button>
            </div>
          </form>
        )}
      </div>
    </aside>
  );
}

/** Renders a reply, putting ``` fences into monospace blocks (plain text fallback). */
function ReplyBody({ content }: { content: string }) {
  const segments = content.split('```');
  const balanced = segments.length % 2 === 1;
  if (!balanced) {
    return <span className="whitespace-pre-wrap">{content}</span>;
  }
  return (
    <>
      {segments.map((segment, index) =>
        index % 2 === 1 ? (
          <pre
            key={index}
            className="my-1.5 overflow-x-auto rounded border border-white/[0.06] bg-ink-950 p-2 font-mono text-[12px] leading-relaxed text-zinc-300"
          >
            {segment.replace(/^[a-z]+\n/, '')}
          </pre>
        ) : (
          <span key={index} className="whitespace-pre-wrap">
            {segment}
          </span>
        ),
      )}
    </>
  );
}
