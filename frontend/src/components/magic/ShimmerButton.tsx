import type { ButtonHTMLAttributes, ReactNode } from 'react'
import { cn } from '../../lib/utils'

type ButtonVariant = 'default' | 'primary'

interface ShimmerButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  /** `primary` is the white CTA; `default` is a hairline ghost button. */
  variant?: ButtonVariant
  children: ReactNode
}

/**
 * Primary action button. Kept as a named component so call sites share one
 * implementation; visually it is a plain, crafted button — no sweep, no glow.
 */
export function ShimmerButton({
  variant = 'default',
  children,
  className,
  ...props
}: ShimmerButtonProps) {
  const skins =
    variant === 'primary'
      ? 'bg-white text-ink-950 hover:bg-slate-200 active:translate-y-px'
      : 'border border-white/10 bg-transparent text-zinc-300 hover:border-white/25 hover:text-white'

  return (
    <button
      className={cn(
        'inline-flex cursor-pointer items-center justify-center gap-2 rounded-md px-4 py-2 text-sm font-medium transition duration-150 disabled:cursor-not-allowed disabled:opacity-50',
        skins,
        className,
      )}
      {...props}
    >
      {children}
    </button>
  )
}
