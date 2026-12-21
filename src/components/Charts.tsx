import { useState } from 'react';
import type {
  AnomalySpike,
  SeverityCounts,
  TimeSeriesBucket,
} from '../types/logsense';

interface ErrorTrendChartProps {
  timeSeries: TimeSeriesBucket[];
  anomalies: AnomalySpike[];
}

export function ErrorTrendChart({ timeSeries, anomalies }: ErrorTrendChartProps) {
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);

  if (timeSeries.length === 0) {
    return (
      <div className="flex h-60 items-center justify-center border border-slate-800/80 bg-[#0d1422] rounded-lg text-sm text-slate-400">
        No time-series data available for this log file.
      </div>
    );
  }

  const maxTotal = Math.max(
    1,
    ...timeSeries.map((b) => Math.max(b.totalCount, b.errorCount + b.criticalCount + b.warningCount))
  );

  const anomalySet = new Set(
    anomalies.filter((a) => a.isAnomaly).map((a) => a.bucketLabel)
  );

  const hovered = hoveredIndex !== null ? timeSeries[hoveredIndex] : null;
  const hoveredAnomaly =
    hovered && anomalySet.has(hovered.bucketLabel)
      ? anomalies.find((a) => a.bucketLabel === hovered.bucketLabel)
      : null;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
        <div className="flex items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs bg-red-500" />
            Critical / Fatal
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs bg-orange-500" />
            Error
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs bg-amber-500" />
            Warning
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs bg-slate-600" />
            Info / Debug
          </span>
        </div>
        <div className="font-mono tabular-nums text-slate-300">
          {hovered ? (
            <span>
              {hovered.bucketLabel} · Total {hovered.totalCount} · Crit{' '}
              {hovered.criticalCount} · Err {hovered.errorCount} · Warn {hovered.warningCount}
              {hoveredAnomaly ? ` · Anomaly z=${hoveredAnomaly.zScore}` : ''}
            </span>
          ) : (
            <span>Hover a time bucket to inspect breakdown</span>
          )}
        </div>
      </div>

      <div className="relative rounded-lg border border-slate-800/80 bg-[#0b111d] p-4">
        <div className="flex h-52 items-end gap-1.5">
          {timeSeries.map((bucket, idx) => {
            const critH = (bucket.criticalCount / maxTotal) * 100;
            const errH = (bucket.errorCount / maxTotal) * 100;
            const warnH = (bucket.warningCount / maxTotal) * 100;
            const infoH = (bucket.infoCount / maxTotal) * 100;
            const isSpike = anomalySet.has(bucket.bucketLabel);
            const isHovered = hoveredIndex === idx;

            return (
              <button
                key={`${bucket.bucketLabel}-${idx}`}
                type="button"
                onMouseEnter={() => setHoveredIndex(idx)}
                onMouseLeave={() => setHoveredIndex(null)}
                onFocus={() => setHoveredIndex(idx)}
                aria-label={`${bucket.bucketLabel}: ${bucket.errorCount} errors, ${bucket.criticalCount} criticals`}
                className={`group relative flex h-full flex-1 flex-col justify-end rounded-xs px-0.5 transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-blue-500 ${
                  isHovered ? 'bg-slate-800/50' : ''
                }`}
              >
                {isSpike && (
                  <span className="mb-1 self-center font-mono text-[10px] font-semibold text-red-400">
                    SPIKE
                  </span>
                )}
                <div className="flex w-full flex-col justify-end overflow-hidden rounded-t-xs" style={{ height: '100%' }}>
                  {critH > 0 && (
                    <div
                      className="w-full bg-red-500 transition-opacity"
                      style={{ height: `${Math.max(2, critH)}%` }}
                    />
                  )}
                  {errH > 0 && (
                    <div
                      className="w-full bg-orange-500 transition-opacity"
                      style={{ height: `${Math.max(2, errH)}%` }}
                    />
                  )}
                  {warnH > 0 && (
                    <div
                      className="w-full bg-amber-500/90 transition-opacity"
                      style={{ height: `${Math.max(2, warnH)}%` }}
                    />
                  )}
                  {infoH > 0 && (
                    <div
                      className="w-full bg-slate-700/80 transition-opacity"
                      style={{ height: `${Math.max(2, infoH)}%` }}
                    />
                  )}
                </div>
              </button>
            );
          })}
        </div>

        <div className="mt-2.5 flex items-center justify-between border-t border-slate-800/80 pt-2 font-mono text-[11px] tabular-nums text-slate-400">
          <span>{timeSeries[0]?.bucketLabel}</span>
          {timeSeries.length > 2 && (
            <span>{timeSeries[Math.floor(timeSeries.length / 2)]?.bucketLabel}</span>
          )}
          <span>{timeSeries[timeSeries.length - 1]?.bucketLabel}</span>
        </div>
      </div>
    </div>
  );
}

interface SeverityDistributionProps {
  counts: SeverityCounts;
  total: number;
}

export function SeverityDistributionChart({ counts, total }: SeverityDistributionProps) {
  const rows: Array<{
    label: string;
    count: number;
    barClass: string;
    textClass: string;
  }> = [
    { label: 'FATAL', count: counts.FATAL, barClass: 'bg-rose-600', textClass: 'text-rose-400' },
    { label: 'CRITICAL', count: counts.CRITICAL, barClass: 'bg-red-500', textClass: 'text-red-400' },
    { label: 'ERROR', count: counts.ERROR, barClass: 'bg-orange-500', textClass: 'text-orange-400' },
    { label: 'WARNING', count: counts.WARNING, barClass: 'bg-amber-500', textClass: 'text-amber-400' },
    { label: 'INFO', count: counts.INFO, barClass: 'bg-emerald-500', textClass: 'text-emerald-400' },
    { label: 'DEBUG', count: counts.DEBUG, barClass: 'bg-sky-500', textClass: 'text-sky-400' },
  ];

  if (counts.UNKNOWN > 0) {
    rows.push({
      label: 'UNKNOWN',
      count: counts.UNKNOWN,
      barClass: 'bg-slate-500',
      textClass: 'text-slate-400',
    });
  }

  return (
    <div className="space-y-3">
      {rows.map((row) => {
        const pct = total > 0 ? (row.count / total) * 100 : 0;
        return (
          <div key={row.label} className="space-y-1">
            <div className="flex items-center justify-between text-xs">
              <span className={`font-mono font-medium ${row.textClass}`}>{row.label}</span>
              <span className="font-mono tabular-nums text-slate-300">
                {row.count.toLocaleString()} ({pct.toFixed(1)}%)
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800/90">
              <div
                className={`h-full rounded-full ${row.barClass}`}
                style={{ width: `${row.count > 0 ? Math.max(2, pct) : 0}%` }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}
