import type { ReactNode } from 'react';
import { ShieldCheck, TriangleAlert } from 'lucide-react';

/** Shared loading / empty / error states so every page behaves consistently. */

export function LoadingSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <div className="space-y-3" role="status" aria-label="Loading">
      {Array.from({ length: rows }).map((_, index) => (
        <div key={index} className="skeleton h-14 w-full" />
      ))}
      <span className="sr-only">Loading…</span>
    </div>
  );
}

export function CardSkeleton({ count = 5 }: { count?: number }) {
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
      {Array.from({ length: count }).map((_, index) => (
        <div key={index} className="skeleton h-24 w-full rounded-lg" />
      ))}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
  icon = <ShieldCheck className="h-7 w-7 text-zinc-400" />,
}: {
  title: string;
  description: string;
  action?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <div className="panel flex flex-col items-center gap-3 px-6 py-14 text-center">
      <span className="text-3xl" aria-hidden="true">
        {icon}
      </span>
      <h3 className="text-lg font-semibold text-white">{title}</h3>
      <p className="max-w-md text-sm text-zinc-400">{description}</p>
      {action}
    </div>
  );
}

export function ErrorState({
  title = 'Something went wrong',
  message,
  onRetry,
}: {
  title?: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="panel border-rose-500/30 p-6">
      <div className="flex items-start gap-3">
        <span className="mt-0.5 text-xl text-rose-400" aria-hidden="true">
          <TriangleAlert className="h-5 w-5" />
        </span>
        <div className="flex-1">
          <h3 className="text-sm font-semibold text-rose-300">{title}</h3>
          <p className="mt-1 text-sm text-zinc-400">{message}</p>
          {onRetry && (
            <button type="button" onClick={onRetry} className="btn-ghost mt-4 !py-1.5 !text-xs">
              Try again
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
