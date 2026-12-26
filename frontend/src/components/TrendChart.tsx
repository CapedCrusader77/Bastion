import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { TrendPoint } from '../types/api';
import { SEVERITY_ORDER, parseDate, severityStyle } from '../lib/severity';

interface Props {
  trend: TrendPoint[];
  height?: number;
}

/** Findings per scan over time, one line per severity. */
export function TrendChart({ trend, height = 300 }: Props) {
  const data = trend.map((point) => ({
    ...point,
    name: `#${point.scan_id}`,
    when: parseDate(point.created_at).toLocaleString(undefined, {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    }),
  }));

  if (data.length === 0) {
    return (
      <div
        className="flex flex-col items-center justify-center gap-2 text-center text-sm text-zinc-500"
        style={{ height }}
      >
        <span className="text-2xl">📈</span>
        Run a scan to start building the trend.
      </div>
    );
  }

  return (
    <div>
    <ResponsiveContainer width="100%" height={height}>
      <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -20 }}>
        <CartesianGrid stroke="rgba(148,163,184,0.12)" strokeDasharray="3 3" vertical={false} />
        <XAxis
          dataKey="name"
          tick={{ fill: '#64748b', fontSize: 11 }}
          stroke="rgba(148,163,184,0.2)"
        />
        <YAxis
          allowDecimals={false}
          tick={{ fill: '#64748b', fontSize: 11 }}
          stroke="rgba(148,163,184,0.2)"
        />
        <Tooltip
          contentStyle={{
            background: '#0b1220',
            border: '1px solid rgba(255,255,255,0.1)',
            borderRadius: 12,
            fontSize: 12,
          }}
          labelStyle={{ color: '#e2e8f0' }}
          labelFormatter={(_label, payload) => {
            const point = payload?.[0]?.payload as { label?: string; when?: string } | undefined;
            return point?.label ? `${point.label} · ${point.when}` : String(_label);
          }}
        />

        {SEVERITY_ORDER.map((severity) => (
          <Line
            key={severity}
            type="monotone"
            dataKey={severity.toLowerCase()}
            name={severityStyle(severity).label}
            stroke={severityStyle(severity).hex}
            strokeWidth={2}
            dot={{ r: 2.5, strokeWidth: 0, fill: severityStyle(severity).hex }}
            activeDot={{ r: 4 }}
            isAnimationActive
          />
        ))}
      </LineChart>
    </ResponsiveContainer>
    {/* Custom legend: guaranteed severity order and colours. */}
    <ul className="mt-2 flex flex-wrap items-center justify-center gap-x-4 gap-y-1 text-[11px] text-zinc-400">
      {SEVERITY_ORDER.map((severity) => (
        <li key={severity} className="flex items-center gap-1.5">
          <span
            className="h-2 w-2 rounded-full"
            style={{ backgroundColor: severityStyle(severity).hex }}
            aria-hidden="true"
          />
          {severityStyle(severity).label}
        </li>
      ))}
    </ul>
    </div>
  );
}
