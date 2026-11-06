import type { Severity } from '../types/api';
import { severityStyle } from '../lib/severity';

interface Props {
  severity: Severity;
  size?: 'sm' | 'md';
}

/** Colour-coded severity pill used in tables and the detail panel. */
export function SeverityBadge({ severity, size = 'sm' }: Props) {
  const style = severityStyle(severity);
  return (
    <span
      className={`chip ${style.bg} ${style.text} ${style.border} border ${
        size === 'md' ? 'px-3 py-1.5 text-xs' : ''
      }`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${style.dot}`} aria-hidden="true" />
      {style.label}
    </span>
  );
}
