import { motion } from 'framer-motion';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import type { Severity, SeverityBreakdown } from '../types/api';
import { SEVERITY_ORDER, severityStyle } from '../lib/severity';

interface Props {
  counts: SeverityBreakdown;
}

/** Donut chart of findings by severity (Recharts). */
export function SeverityDonut({ counts }: Props) {
  const data = SEVERITY_ORDER.map((severity) => ({
    name: severityStyle(severity).label,
    severity,
    value: counts[severity.toLowerCase() as Lowercase<Severity>],
    color: severityStyle(severity).hex,
  }));

  const total = data.reduce((sum, entry) => sum + entry.value, 0);
  const visible = data.filter((entry) => entry.value > 0);

  if (total === 0) {
    return (
      <div className="flex h-[260px] flex-col items-center justify-center gap-2 text-center">
        <div className="flex h-24 w-24 items-center justify-center rounded-full border border-emerald-500/30 bg-emerald-500/10 text-3xl">
          ✓
        </div>
        <p className="text-sm font-semibold text-emerald-300">No findings</p>
        <p className="max-w-[220px] text-xs text-zinc-500">
          Every rule passed for these files.
        </p>
      </div>
    );
  }

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.96 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.3 }}
      className="relative h-[260px] w-full"
    >
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie
            data={visible}
            dataKey="value"
            nameKey="name"
            innerRadius="62%"
            outerRadius="88%"
            paddingAngle={2}
            stroke="#04070d"
            strokeWidth={2}
            isAnimationActive
          >
            {visible.map((entry) => (
              <Cell key={entry.severity} fill={entry.color} />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{
              background: '#0b1220',
              border: '1px solid rgba(255,255,255,0.1)',
              borderRadius: 12,
              fontSize: 12,
              color: '#e2e8f0',
            }}
            itemStyle={{ color: '#e2e8f0' }}
          />
        </PieChart>
      </ResponsiveContainer>

      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-3xl font-bold tabular-nums text-white">{total}</span>
        <span className="label mt-0.5">findings</span>
      </div>
    </motion.div>
  );
}
