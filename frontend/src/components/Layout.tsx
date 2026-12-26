import { Suspense } from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import { motion } from 'framer-motion';
import { KeyRound, MessageSquare, ShieldCheck } from 'lucide-react';
import { LoadingSkeleton } from './States';
import { ApiKeyModal } from './ApiKeyModal';
import { ChatSidebar } from './ChatSidebar';
import { GridBackground } from './magic/GridBackground';
import { maskApiKey, openApiKeyModal, useApiKey } from '../lib/apiKey';
import { toggleChat, useChat } from '../lib/chat';

const NAV = [
  { to: '/', label: 'Upload', end: true },
  { to: '/scans', label: 'History', end: false },
];

/**
 * App shell: static grid backdrop, sticky hairline header, navigation,
 * page-transition container and the shared Gemini key dialog.
 */
export function Layout() {
  const apiKey = useApiKey();
  const { open: chatOpen } = useChat();

  return (
    <div
      className={`relative flex min-h-full flex-col transition-[margin-right] duration-300 ease-out ${
        chatOpen ? 'lg:mr-[400px]' : ''
      }`}
    >
      <GridBackground className="fixed inset-0 z-0" gap={44} opacity={0.022} />

      <header className="sticky top-0 z-30 border-b border-white/[0.08] bg-ink-950/85 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <NavLink to="/" className="group flex items-center gap-3">
            <span className="flex h-8 w-8 items-center justify-center rounded-md border border-white/10 bg-white/[0.04] text-white transition group-hover:border-white/25">
              <svg viewBox="0 0 24 24" className="h-4.5 w-4.5" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.7">
                <path d="M12 3l7 3v6c0 4.2-2.9 7.6-7 9-4.1-1.4-7-4.8-7-9V6l7-3z" />
                <path d="M9 12l2 2 4-4" />
              </svg>
            </span>
            <span className="leading-tight">
              <span className="block text-[13px] font-semibold tracking-tight text-white">
                IaC Security Reviewer
              </span>
              <span className="block font-mono text-[10px] uppercase tracking-wider text-zinc-600">
                Terraform &amp; Kubernetes risk analysis
              </span>
            </span>
          </NavLink>

          <div className="flex items-center gap-2">
            <nav className="flex items-center gap-0.5 rounded-lg border border-white/[0.08] bg-white/[0.03] p-0.5">
              {NAV.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) =>
                    `rounded-md px-3 py-1.5 text-[13px] font-medium transition ${
                      isActive
                        ? 'bg-white/[0.1] text-white'
                        : 'text-zinc-500 hover:text-zinc-200'
                    }`
                  }
                >
                  {item.label}
                </NavLink>
              ))}
            </nav>

            {/* Ask-AI chat sidebar toggle. */}
            <motion.button
              type="button"
              onClick={toggleChat}
              whileTap={{ scale: 0.97 }}
              title="Chat with Gemini about your scans"
              className={`flex items-center gap-1.5 rounded-md border px-3 py-2 font-mono text-[11px] font-medium transition ${
                chatOpen
                  ? 'border-white/25 bg-white/[0.08] text-white'
                  : 'border-white/10 bg-white/[0.03] text-zinc-400 hover:border-white/25 hover:text-zinc-100'
              }`}
            >
              <MessageSquare className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">{chatOpen ? 'Close AI' : 'Ask AI'}</span>
            </motion.button>

            {/* Gemini key status + dialog trigger. */}
            <motion.button
              type="button"
              onClick={openApiKeyModal}
              whileTap={{ scale: 0.97 }}
              title={
                apiKey
                  ? `Gemini key active (${maskApiKey(apiKey)}) — click to change`
                  : 'Add a free Gemini API key for AI explanations'
              }
              className={`flex items-center gap-1.5 rounded-md border px-3 py-2 font-mono text-[11px] font-medium transition ${
                apiKey
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:border-emerald-500/50'
                  : 'border-white/10 bg-white/[0.03] text-zinc-400 hover:border-white/25 hover:text-zinc-100'
              }`}
            >
              {apiKey ? (
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span className="hidden sm:inline">{apiKey ? 'AI key active' : 'Add AI key'}</span>
              {apiKey && <span>{maskApiKey(apiKey)}</span>}
            </motion.button>
          </div>
        </div>
      </header>

      <motion.main
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.25 }}
        className="relative mx-auto w-full max-w-7xl flex-1 px-4 py-8 sm:px-6"
      >
        <Suspense fallback={<LoadingSkeleton rows={5} />}>
          <Outlet />
        </Suspense>
      </motion.main>

      <footer className="relative z-10 border-t border-white/[0.06] px-4 py-4 text-center text-[11px] text-zinc-600 sm:px-6">
        Findings come from the configured scanner. Always review a suggested fix before applying it.
      </footer>

      <ApiKeyModal />
      <ChatSidebar />
    </div>
  );
}
