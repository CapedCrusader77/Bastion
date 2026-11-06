import { cn } from '../../lib/utils'

interface GridBackgroundProps {
  className?: string
  gap?: number
  opacity?: number
}

/**
 * Static blueprint grid backdrop. Deliberately motionless: texture for the
 * page, nothing that loops.
 */
export function GridBackground({
  className,
  gap = 44,
  opacity = 0.022,
}: GridBackgroundProps) {
  return (
    <div
      aria-hidden="true"
      className={cn('pointer-events-none absolute inset-0 overflow-hidden', className)}
      style={{
        backgroundImage: `linear-gradient(to right, rgba(255,255,255,${opacity}) 1px, transparent 1px), linear-gradient(to bottom, rgba(255,255,255,${opacity}) 1px, transparent 1px)`,
        backgroundSize: `${gap}px ${gap}px`,
        maskImage: 'radial-gradient(ellipse 90% 70% at 50% 30%, black 40%, transparent 85%)',
        WebkitMaskImage: 'radial-gradient(ellipse 90% 70% at 50% 30%, black 40%, transparent 85%)',
      }}
    />
  )
}
