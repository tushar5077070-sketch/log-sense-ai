import { useState } from 'react';
import type {
  AnomalySpike,
  SeverityCounts,
  TimeSeriesBucket,
} from '../types/logsense';
import { SEVERITY_META } from './ui/DesignSystem';

interface ErrorTrendChartProps {
  timeSeries: TimeSeriesBucket[];
  anomalies: AnomalySpike[];
  onSelectBucket?: (bucket: TimeSeriesBucket) => void;
  activeBucketLabel?: string | null;
  compact?: boolean;
}

export function ErrorTrendChart({
  timeSeries,
  anomalies,
  onSelectBucket,
  activeBucketLabel = null,
  compact = false,
}: ErrorTrendChartProps) {
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);

  if (timeSeries.length === 0) {
    return (
      <div className="flex h-48 items-center justify-center rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] text-xs text-neutral-500 dark:text-[#8693ab]">
        No time-series data available for this log file.
      </div>
    );
  }

  const maxTotal = Math.max(
    1,
    ...timeSeries.map((b) =>
      Math.max(b.totalCount, b.errorCount + b.criticalCount + b.warningCount)
    )
  );

  const anomalyMap = new Map(
    anomalies.filter((a) => a.isAnomaly).map((a) => [a.bucketLabel, a])
  );

  const hovered = hoveredIndex !== null ? timeSeries[hoveredIndex] : null;
  const hoveredAnomaly = hovered ? anomalyMap.get(hovered.bucketLabel) ?? null : null;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-neutral-600 dark:text-[#94a0b8]">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-[2px] bg-red-500" />
            Critical
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-[2px] bg-orange-500" />
            Error
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-[2px] bg-amber-500" />
            Warning
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-[2px] bg-neutral-300 dark:bg-[#353f52]" />
            Info / Debug
          </span>
        </div>

        <div
          aria-live="polite"
          className="font-mono text-[11px] tabular-nums text-neutral-600 dark:text-[#94a0b8]"
        >
          {hovered ? (
            <span>
              {hovered.bucketLabel} · {hovered.totalCount} total ·{' '}
              <span className="text-red-600 dark:text-red-400">{hovered.criticalCount} crit</span> ·{' '}
              <span className="text-orange-600 dark:text-orange-400">{hovered.errorCount} err</span> ·{' '}
              <span className="text-amber-600 dark:text-amber-400">{hovered.warningCount} warn</span>
              {hoveredAnomaly ? ` · Spike z=${hoveredAnomaly.zScore.toFixed(1)}` : ''}
            </span>
          ) : (
            <span>
              {onSelectBucket
                ? 'Hover or focus a bar · Click to filter window'
                : 'Hover or focus a bar for breakdown'}
            </span>
          )}
        </div>
      </div>

      <div className="relative rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] px-4 pt-5 pb-3">
        {/* Horizontal reference lines */}
        <div
          aria-hidden="true"
          className={`pointer-events-none absolute inset-x-4 top-5 ${compact ? 'bottom-10' : 'bottom-11'} flex flex-col justify-between`}
        >
          {[1, 0.5, 0].map((ratio) => (
            <div
              key={ratio}
              className="flex items-center border-b border-dashed border-[#e3e7ed] dark:border-[#1e2430] text-[10px] font-mono tabular-nums text-neutral-400 dark:text-[#5d687d]"
            >
              <span className="pr-2 -translate-y-1.5">{Math.round(maxTotal * ratio)}</span>
            </div>
          ))}
        </div>

        <div className={`relative flex ${compact ? 'h-40' : 'h-56'} items-end gap-1.5 pl-7`}>
          {timeSeries.map((bucket, idx) => {
            const critH = (bucket.criticalCount / maxTotal) * 100;
            const errH = (bucket.errorCount / maxTotal) * 100;
            const warnH = (bucket.warningCount / maxTotal) * 100;
            const infoH = (bucket.infoCount / maxTotal) * 100;
            const anomaly = anomalyMap.get(bucket.bucketLabel);
            const isSpike = Boolean(anomaly);
            const isActive = hoveredIndex === idx;
            const isSelected = activeBucketLabel === bucket.bucketLabel;

            const bucketFailTotal = bucket.criticalCount + bucket.errorCount;
            const bucketErrPct =
              bucket.totalCount > 0
                ? ((bucketFailTotal / bucket.totalCount) * 100).toFixed(0)
                : '0';

            // Keep tooltip inside chart bounds on left & right edge buckets
            const tooltipPositionClass =
              idx <= 1
                ? 'left-0 translate-x-0'
                : idx >= timeSeries.length - 2
                  ? 'right-0 translate-x-0'
                  : 'left-1/2 -translate-x-1/2';

            return (
              <button
                key={`${bucket.bucketLabel}-${idx}`}
                type="button"
                onMouseEnter={() => setHoveredIndex(idx)}
                onMouseLeave={() => setHoveredIndex(null)}
                onFocus={() => setHoveredIndex(idx)}
                onBlur={() => setHoveredIndex(null)}
                onClick={() => onSelectBucket?.(bucket)}
                aria-pressed={onSelectBucket ? isSelected : undefined}
                aria-label={`${bucket.bucketLabel}: ${bucket.totalCount} logs, ${bucket.criticalCount} critical, ${bucket.errorCount} error, ${bucket.warningCount} warning${isSpike ? `, anomaly spike z=${anomaly!.zScore.toFixed(1)}` : ''}${onSelectBucket ? '. Click to focus this time window.' : ''}`}
                className={`group relative flex h-full flex-1 flex-col justify-end rounded-xs px-0.5 transition-colors duration-150 ${
                  isSelected
                    ? 'bg-blue-500/18 ring-1 ring-blue-500'
                    : isActive
                      ? 'bg-neutral-200/60 dark:bg-[#1c212c]'
                      : ''
                }`}
              >
                {isActive && (
                  <div
                    role="tooltip"
                    className={`animate-panel-expand pointer-events-none absolute -top-2 z-30 -translate-y-full min-w-[185px] whitespace-nowrap rounded-lg border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-3 py-2 text-left font-mono text-[11px] text-neutral-800 dark:text-[#e6eaf2] shadow-xl shadow-black/15 dark:shadow-black/55 ${tooltipPositionClass}`}
                  >
                    <div className="flex items-center justify-between gap-3">
                      <span className="font-semibold text-neutral-900 dark:text-white">
                        {bucket.bucketLabel}
                      </span>
                      <span className="text-[10px] text-neutral-500 dark:text-[#8693ab]">
                        {bucket.totalCount} logs
                      </span>
                    </div>
                    <div className="mt-1.5 grid grid-cols-2 gap-x-3 gap-y-0.5 text-[10px] tabular-nums">
                      <span className="text-red-600 dark:text-red-400">
                        Crit: {bucket.criticalCount}
                      </span>
                      <span className="text-orange-600 dark:text-orange-400">
                        Err: {bucket.errorCount}
                      </span>
                      <span className="text-amber-600 dark:text-amber-400">
                        Warn: {bucket.warningCount}
                      </span>
                      <span className="text-neutral-500 dark:text-[#94a0b8]">
                        Info: {bucket.infoCount}
                      </span>
                    </div>
                    <div className="mt-1.5 border-t border-[#e3e7ed] dark:border-[#232936] pt-1 flex items-center justify-between gap-2 text-[10px] text-neutral-500 dark:text-[#8693ab]">
                      <span>{bucketErrPct}% failure rate</span>
                      {anomaly && (
                        <span className="font-semibold text-red-600 dark:text-red-400">
                          Spike z={anomaly.zScore.toFixed(1)}
                        </span>
                      )}
                    </div>
                    {anomaly?.anomalyReason && (
                      <div className="mt-1 max-w-[220px] whitespace-normal text-[10px] font-sans leading-snug text-red-600 dark:text-red-300">
                        {anomaly.anomalyReason}
                      </div>
                    )}
                    {onSelectBucket && (
                      <div className="mt-1 text-[10px] font-sans text-blue-600 dark:text-blue-400">
                        {isSelected ? 'Click to clear window' : 'Click to inspect window →'}
                      </div>
                    )}
                  </div>
                )}

                <div className="flex h-full w-full flex-col justify-end">
                  {isSpike && (
                    <span className="mb-1 self-center font-mono text-[9px] font-semibold tracking-wide text-red-600 dark:text-red-400">
                      !
                    </span>
                  )}
                  <div className="flex w-full flex-col justify-end overflow-hidden rounded-t-[2px] h-full">
                    {critH > 0 && (
                      <div
                        className="w-full bg-red-500 transition-all duration-200 group-hover:opacity-100 opacity-90"
                        style={{ height: `${Math.max(3, critH)}%` }}
                      />
                    )}
                    {errH > 0 && (
                      <div
                        className="w-full bg-orange-500 transition-all duration-200 group-hover:opacity-100 opacity-90"
                        style={{ height: `${Math.max(3, errH)}%` }}
                      />
                    )}
                    {warnH > 0 && (
                      <div
                        className="w-full bg-amber-500 transition-all duration-200 group-hover:opacity-100 opacity-85"
                        style={{ height: `${Math.max(2, warnH)}%` }}
                      />
                    )}
                    {infoH > 0 && (
                      <div
                        className="w-full bg-neutral-300 dark:bg-[#2d3647] transition-all duration-200 group-hover:opacity-100 opacity-80"
                        style={{ height: `${Math.max(2, infoH)}%` }}
                      />
                    )}
                  </div>
                </div>
              </button>
            );
          })}
        </div>

        <div className="mt-2.5 flex items-center justify-between border-t border-[#e3e7ed] dark:border-[#1e2430] pl-7 pt-2 font-mono text-[10px] tabular-nums text-neutral-500 dark:text-[#7a869e]">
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
  onSelectLevel?: (level: 'FATAL' | 'CRITICAL' | 'ERROR' | 'WARNING' | 'INFO' | 'DEBUG') => void;
}

export function SeverityDistributionChart({
  counts,
  total,
  onSelectLevel,
}: SeverityDistributionProps) {
  const levels = ['FATAL', 'CRITICAL', 'ERROR', 'WARNING', 'INFO', 'DEBUG'] as const;
  type DistLevel = (typeof levels)[number];
  const [activeLevel, setActiveLevel] = useState<DistLevel | null>(null);

  const rows = levels.map((lvl) => ({
    level: lvl,
    count: counts[lvl],
    ...SEVERITY_META[lvl],
  }));

  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  let cumulativeOffset = 0;
  const segments = rows
    .filter((r) => r.count > 0 && total > 0)
    .map((r) => {
      const length = (r.count / total) * circumference;
      const seg = { ...r, length, offset: cumulativeOffset };
      cumulativeOffset += length;
      return seg;
    });

  const problemTotal = counts.FATAL + counts.CRITICAL + counts.ERROR;
  const problemPct = total > 0 ? ((problemTotal / total) * 100).toFixed(1) : '0.0';
  const activeRow = activeLevel ? rows.find((r) => r.level === activeLevel) ?? null : null;
  const activePct =
    activeRow && total > 0 ? ((activeRow.count / total) * 100).toFixed(1) : '0.0';

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-4 border-b border-[#e3e7ed] dark:border-[#1e2430] pb-4">
        <svg viewBox="0 0 90 90" className="h-20 w-20 shrink-0 -rotate-90" aria-hidden="true">
          <circle
            cx="45"
            cy="45"
            r={radius}
            fill="none"
            className="stroke-[#e3e7ed] dark:stroke-[#1c212c]"
            strokeWidth="10"
          />
          {segments.map((seg) => {
            const dimmed = activeLevel !== null && activeLevel !== seg.level;
            return (
              <circle
                key={seg.level}
                cx="45"
                cy="45"
                r={radius}
                fill="none"
                stroke={seg.hex}
                strokeWidth={activeLevel === seg.level ? 12 : 10}
                strokeDasharray={`${seg.length} ${circumference}`}
                strokeDashoffset={-seg.offset}
                onMouseEnter={() => setActiveLevel(seg.level)}
                onMouseLeave={() => setActiveLevel(null)}
                onClick={() => onSelectLevel?.(seg.level)}
                style={{
                  opacity: dimmed ? 0.28 : 1,
                  cursor: onSelectLevel ? 'pointer' : 'default',
                  transition: 'opacity 150ms ease, stroke-width 150ms ease',
                }}
              />
            );
          })}
        </svg>
        <div className="min-w-0 space-y-0.5">
          {activeRow ? (
            <>
              <p className={`font-mono text-lg font-semibold tabular-nums ${activeRow.textClass}`}>
                {activePct}% {activeRow.shortLabel}
              </p>
              <p className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#8693ab]">
                {activeRow.count.toLocaleString()} of {total.toLocaleString()} entries
              </p>
              {onSelectLevel && (
                <p className="text-[11px] text-blue-600 dark:text-blue-400">
                  Click to filter logs →
                </p>
              )}
            </>
          ) : (
            <>
              <p className="font-mono text-lg font-semibold tabular-nums text-neutral-900 dark:text-white">
                {problemPct}% error rate
              </p>
              <p className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#8693ab]">
                {problemTotal.toLocaleString()} err/crit · {counts.WARNING.toLocaleString()} warn
              </p>
              {counts.UNKNOWN > 0 && (
                <p className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#7a869e]">
                  {counts.UNKNOWN.toLocaleString()} unclassified lines
                </p>
              )}
            </>
          )}
        </div>
      </div>

      <div className="space-y-1">
        {rows.map((row) => {
          const pct = total > 0 ? (row.count / total) * 100 : 0;
          const isActive = activeLevel === row.level;
          const content = (
            <>
              <div className="flex items-center justify-between text-xs">
                <span className={`font-mono font-medium ${row.textClass}`}>{row.shortLabel}</span>
                <span className="font-mono text-[11px] tabular-nums text-neutral-600 dark:text-[#94a0b8]">
                  {row.count.toLocaleString()} · {pct.toFixed(1)}%
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#e3e7ed] dark:bg-[#1c212c]">
                <div
                  className={`h-full rounded-full ${row.barClass} transition-all duration-200`}
                  style={{ width: `${row.count > 0 ? Math.max(2, pct) : 0}%` }}
                />
              </div>
            </>
          );

          if (onSelectLevel) {
            return (
              <button
                key={row.level}
                type="button"
                onMouseEnter={() => setActiveLevel(row.level)}
                onMouseLeave={() => setActiveLevel(null)}
                onFocus={() => setActiveLevel(row.level)}
                onBlur={() => setActiveLevel(null)}
                onClick={() => onSelectLevel(row.level)}
                className={`block w-full rounded-md px-2 py-1.5 text-left space-y-1 transition-colors duration-150 ${
                  isActive
                    ? 'bg-[#f1f3f6] dark:bg-[#161a23]'
                    : 'hover:bg-[#f5f6f8] dark:hover:bg-[#161a23]'
                }`}
              >
                {content}
              </button>
            );
          }

          return (
            <div
              key={row.level}
              onMouseEnter={() => setActiveLevel(row.level)}
              onMouseLeave={() => setActiveLevel(null)}
              className={`space-y-1 rounded-md px-2 py-1 transition-colors ${
                isActive ? 'bg-[#f5f6f8] dark:bg-[#161a23]' : ''
              }`}
            >
              {content}
            </div>
          );
        })}
      </div>
    </div>
  );
}
