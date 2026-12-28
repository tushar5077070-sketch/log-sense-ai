import { useState } from 'react';
import { CheckCircle2, Layers, Repeat, Server } from 'lucide-react';
import type { HistoricalAnalytics, IncidentCategory } from '../types/logsense';
import { EmptyState, MetricCard } from './ui/DesignSystem';

interface HistoricalAnalyticsSectionProps {
  analytics: HistoricalAnalytics | null;
  loading: boolean;
  onFilterByCategory: (category: IncidentCategory) => void;
  onOpenInvestigation: (id: string) => void;
  onNavigateUpload: () => void;
}

export function HistoricalAnalyticsSection({
  analytics,
  loading,
  onFilterByCategory,
  onOpenInvestigation,
  onNavigateUpload,
}: HistoricalAnalyticsSectionProps) {
  const [hoveredDayIndex, setHoveredDayIndex] = useState<number | null>(null);

  if (loading && !analytics) {
    return (
      <div className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-8 text-center text-xs text-neutral-500 dark:text-[#8693ab]">
        Loading historical investigation analytics...
      </div>
    );
  }

  if (!analytics || analytics.totalInvestigations === 0) {
    return (
      <EmptyState
        title="No historical analytics yet"
        description="Analyze two or more log files in this workspace to unlock recurring error tracking, category breakdowns, and regression insights."
        actionLabel="Upload logs"
        onAction={onNavigateUpload}
      />
    );
  }

  const maxCategoryCount = Math.max(1, ...analytics.byCategory.map((c) => c.count));

  return (
    <div className="space-y-5">
      {/* Top KPI Cards */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
        <MetricCard
          label="Total incidents"
          value={analytics.totalInvestigations.toLocaleString()}
          meta={`${analytics.resolvedCount} resolved · ${analytics.openCount + analytics.investigatingCount} active`}
        />
        <MetricCard
          label="Verified causes"
          value={analytics.verifiedRootCauseCount.toLocaleString()}
          meta={`${Math.round((analytics.verifiedRootCauseCount / Math.max(1, analytics.totalInvestigations)) * 100)}% of history`}
          toneClass="text-emerald-600 dark:text-emerald-400"
        />
        <MetricCard
          label="Approved fixes"
          value={analytics.approvedResolutionCount.toLocaleString()}
          meta={`${analytics.confirmedMatchCount} confirmed link${analytics.confirmedMatchCount === 1 ? '' : 's'}`}
          toneClass="text-blue-600 dark:text-blue-400"
        />
        <MetricCard
          label="Potential regressions"
          value={analytics.potentialRegressionCount.toLocaleString()}
          meta="Active matching resolved"
          toneClass={
            analytics.potentialRegressionCount > 0
              ? 'text-amber-600 dark:text-amber-400'
              : 'text-neutral-900 dark:text-white'
          }
        />
        <MetricCard
          label="Avg time to resolve"
          value={
            analytics.avgResolutionHours !== null
              ? analytics.avgResolutionHours < 1
                ? `${Math.max(1, Math.round(analytics.avgResolutionHours * 60))}m`
                : `${analytics.avgResolutionHours}h`
              : '—'
          }
          meta={
            analytics.avgResolutionHours !== null
              ? 'From resolved records'
              : 'No resolved timestamps'
          }
        />
      </div>

      {/* Category Breakdown & Volume Over Time */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <section className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 space-y-3">
          <div className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
            <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              Incidents by category
            </h3>
          </div>
          <div className="space-y-2.5">
            {analytics.byCategory.map((cat) => (
              <button
                key={cat.category}
                type="button"
                onClick={() => onFilterByCategory(cat.category)}
                className="block w-full text-left group"
              >
                <div className="flex items-center justify-between text-xs mb-1">
                  <span className="font-medium text-neutral-800 dark:text-[#d5dce8] group-hover:text-blue-600 dark:group-hover:text-blue-400">
                    {cat.category}
                  </span>
                  <span className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#8693ab]">
                    {cat.count} ({cat.resolvedCount} resolved · {cat.criticalCount} crit)
                  </span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-neutral-100 dark:bg-[#1a1f2a]">
                  <div
                    className="h-full rounded-full bg-blue-500/80 transition-all group-hover:bg-blue-500"
                    style={{ width: `${Math.max(4, (cat.count / maxCategoryCount) * 100)}%` }}
                  />
                </div>
              </button>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              Incident activity by day
            </h3>
            <div className="flex items-center gap-3 text-[11px] text-neutral-500 dark:text-[#8693ab]">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-[2px] bg-blue-500" />
                Total
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-[2px] bg-emerald-500" />
                Resolved
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-[2px] bg-red-500" />
                Critical
              </span>
            </div>
          </div>

          {(() => {
            const days = analytics.timelineByDay;
            if (days.length === 0) {
              return (
                <div className="flex h-48 items-center justify-center rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] text-xs text-neutral-500 dark:text-[#8693ab]">
                  No dated incident history available yet.
                </div>
              );
            }
            const maxDayTotal = Math.max(1, ...days.map((d) => Math.max(d.total, d.resolved, d.critical)));
            const hoveredDay = hoveredDayIndex !== null ? days[hoveredDayIndex] : null;
            return (
              <div className="space-y-2">
                <div
                  aria-live="polite"
                  className="h-4 font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#94a0b8]"
                >
                  {hoveredDay ? (
                    <span>
                      {hoveredDay.date} · {hoveredDay.total} total ·{' '}
                      <span className="text-emerald-600 dark:text-emerald-400">
                        {hoveredDay.resolved} resolved
                      </span>{' '}
                      ·{' '}
                      <span className="text-red-600 dark:text-red-400">
                        {hoveredDay.critical} with criticals
                      </span>
                    </span>
                  ) : (
                    <span>Hover or focus a day bar for exact counts</span>
                  )}
                </div>
                <div className="flex h-44 items-end gap-2 rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] px-3 pt-4 pb-2 overflow-x-auto">
                  {days.map((day, idx) => {
                    const totalH = Math.max(day.total > 0 ? 6 : 0, Math.round((day.total / maxDayTotal) * 100));
                    const resH = Math.max(day.resolved > 0 ? 6 : 0, Math.round((day.resolved / maxDayTotal) * 100));
                    const critH = Math.max(day.critical > 0 ? 6 : 0, Math.round((day.critical / maxDayTotal) * 100));
                    const isHovered = hoveredDayIndex === idx;
                    return (
                      <button
                        key={day.date}
                        type="button"
                        onMouseEnter={() => setHoveredDayIndex(idx)}
                        onMouseLeave={() => setHoveredDayIndex(null)}
                        onFocus={() => setHoveredDayIndex(idx)}
                        onBlur={() => setHoveredDayIndex(null)}
                        aria-label={`${day.date}: ${day.total} total, ${day.resolved} resolved, ${day.critical} with criticals`}
                        className={`flex min-w-[44px] flex-1 flex-col items-center justify-end gap-1.5 h-full rounded px-1 pt-1 transition-colors focus:outline-none focus:ring-1 focus:ring-blue-500 ${
                          isHovered ? 'bg-blue-500/10' : ''
                        }`}
                      >
                        <div className="flex h-28 w-full max-w-[40px] items-end justify-center gap-1">
                          <span
                            className="w-2.5 rounded-t-[2px] bg-blue-500 transition-all"
                            style={{ height: `${totalH}%` }}
                          />
                          <span
                            className="w-2.5 rounded-t-[2px] bg-emerald-500 transition-all"
                            style={{ height: `${resH}%` }}
                          />
                          <span
                            className="w-2.5 rounded-t-[2px] bg-red-500 transition-all"
                            style={{ height: `${critH}%` }}
                          />
                        </div>
                        <span className="font-mono text-[10px] tabular-nums text-neutral-500 dark:text-[#7a869e] whitespace-nowrap">
                          {day.date.slice(5)}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })()}
        </section>
      </div>

      {/* Top Recurring Error Patterns Across Multiple Incidents */}
      <section className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] overflow-hidden">
        <div className="flex items-center justify-between gap-2 border-b border-[#e3e7ed] dark:border-[#1e2430] px-4 py-3">
          <div className="flex items-center gap-2">
            <Repeat className="h-4 w-4 text-orange-600 dark:text-orange-400 shrink-0" />
            <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              Recurring errors across multiple investigations
            </h3>
          </div>
          <span className="font-mono text-xs tabular-nums text-neutral-500 dark:text-[#8693ab]">
            {analytics.topRecurringErrors.length} pattern{analytics.topRecurringErrors.length === 1 ? '' : 's'}
          </span>
        </div>

        {analytics.topRecurringErrors.length === 0 ? (
          <div className="px-4 py-8 text-center text-xs text-neutral-500 dark:text-[#8693ab]">
            No normalized error templates have appeared across 2 or more separate investigations yet.
          </div>
        ) : (
          <div className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
            {analytics.topRecurringErrors.map((err, idx) => (
              <div key={idx} className="px-4 py-3 space-y-1.5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <p className="font-mono text-xs text-neutral-900 dark:text-[#e6eaf2] break-all flex-1 min-w-[200px]">
                    {err.template}
                  </p>
                  <div className="flex shrink-0 items-center gap-3 font-mono text-[11px] tabular-nums">
                    <span className="text-orange-600 dark:text-orange-400 font-medium">
                      {err.incidentCount} incidents
                    </span>
                    <span className="text-neutral-500 dark:text-[#8693ab]">
                      {err.totalOccurrences} hits
                    </span>
                    {err.hasApprovedResolution && (
                      <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                        <CheckCircle2 className="h-3 w-3" />
                        Fix documented
                      </span>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-neutral-500 dark:text-[#7a869e]">
                  <span>Services: {err.services.join(', ') || 'unknown'}</span>
                  <span>Categories: {err.categories.join(', ')}</span>
                  <div className="flex items-center gap-1.5">
                    {err.sampleInvestigationIds.slice(0, 3).map((id, i) => (
                      <button
                        key={id}
                        type="button"
                        onClick={() => onOpenInvestigation(id)}
                        className="font-mono text-blue-600 dark:text-blue-400 hover:underline"
                      >
                        Case #{i + 1}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Most Affected Services */}
      {analytics.topServices.length > 0 && (
        <section className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 space-y-3">
          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
            <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              Most affected services across history
            </h3>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {analytics.topServices.map((svc) => (
              <div
                key={svc.service}
                className="flex items-center justify-between rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0d1016] px-3 py-2 text-xs"
              >
                <span className="font-mono font-medium text-neutral-900 dark:text-white truncate">
                  {svc.service}
                </span>
                <span className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#8693ab] shrink-0 ml-2">
                  {svc.incidentCount} inc · {svc.totalErrors} err
                </span>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
