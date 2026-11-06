import { motion } from 'framer-motion';
import type { SeverityBreakdown } from '../types/api';
import { severityStyle } from '../lib/severity';

interface Props {
  counts: SeverityBreakdown;
}

const CARDS = [
  { key: 'total', label: 'Total findings', severity: null },
  { key: 'critical', label: 'Critical', severity: 'CRITICAL' },
  { key: 'high', label: 'High', severity: 'HIGH' },
  { key: 'medium', label: 'Medium', severity: 'MEDIUM' },
  { key: 'low', label: 'Low', severity: 'LOW' },
] as const;

/** Row of severity counters shown at the top of the results page. */
export function SummaryCards({ counts }: Props) {
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
      {CARDS.map((card, index) => {
        const value = card.key === 'total' ? counts.total : counts[card.key];
        const style = card.severity ? severityStyle(card.severity) : null;

        return (
          <motion.div
            key={card.key}
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.25, delay: index * 0.04 }}
            className={`panel panel-hover p-4 ${style ? style.border : 'border-white/10'}`}
          >
            <div className="flex items-center justify-between">
              <span className="label">{card.label}</span>
              {style && <span className={`h-2 w-2 rounded-full ${style.dot}`} aria-hidden="true" />}
            </div>
            <p
              className={`mt-2 text-3xl font-bold tabular-nums ${style ? style.text : 'text-white'}`}
            >
              {value}
            </p>
          </motion.div>
        );
      })}
    </div>
  );
}
