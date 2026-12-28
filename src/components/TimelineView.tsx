import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Clock,
  FileText,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import type {
  InvestigationListItem,
  InvestigationRecord,
  InvestigationStatus,
  LogLevel,
  ParsedLogEntry,
  SampleLogMeta,
  TimeSeriesBucket,
  WorkspaceSettings,
} from '../types/logsense';
import { ErrorTrendChart } from './Charts';
import { EventContextPanel } from './EventContextPanel';
import { DashboardSkeleton } from './Skeletons';
import {
  EmptyState,
  MetricCard,
  PageHeader,
  SEVERITY_META,
  StatusToggle,
} from './ui/DesignSystem';

interface TimelineViewProps {
  investigation: InvestigationRecord | null;
  history: InvestigationListItem[];
  samples: SampleLogMeta[];
  loading: boolean;
  bootstrapping: boolean;
  settings: WorkspaceSettings;
  assistantOpen: boolean;
  selectedEventLine: number | null;
  initialBucket?: TimeSeriesBucket | null;
  onClearInitialBucket?: () => void;
  onSelectEventLine: (lineNumber: number | null) => void;
  onOpenExplorerWithLevel: (level: 'ALL' | LogLevel, service?: string) => void;
  onOpenExplorerAtLine: (lineNumber: number) => void;
  onOpenInvestigation: (id: string) => void;
  onUpdateStatus: (status: InvestigationStatus) => void;
  onRunSample: (sampleId: string) => void;
  onNavigate: (tab: string) => void;
  onAskAiAboutEvent: (entry: ParsedLogEntry) => void;
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

type TimelineFilter = 'KEY' | 'ALL' | 'CRITICAL' | 'ERROR' | 'WARNING' | 'INFO';

const INITIAL_RENDER_CAP = 120;

function formatTime(ts: string | null, mode: 'utc' | 'local'): string {
  if (!ts) return '—';
  const ms = Date.parse(ts);
  if (Number.isNaN(ms)) return ts;
  if (mode === 'local') {
    return new Date(ms).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  }
  return new Date(ms).toISOString().slice(11, 19);
}

/**
 * Matches an entry against either a timestamp bucket or a positional "Line X" bucket.
 */
function matchesBucket(entry: ParsedLogEntry, bucket: TimeSeriesBucket): boolean {
  const startMs = Date.parse(bucket.startTime);
  const endMs = Date.parse(bucket.endTime);
  if (!Number.isNaN(startMs) && !Number.isNaN(endMs) && entry.timestampMs !== null) {
    return entry.timestampMs >= startMs && entry.timestampMs <= endMs;
  }
  const startLineMatch = bucket.startTime.match(/^Line\s+(\d+)$/i);
  const endLineMatch = bucket.endTime.match(/^Line\s+(\d+)$/i);
  if (startLineMatch && endLineMatch) {
    const startLine = Number(startLineMatch[1]);
    const endLine = Number(endLineMatch[1]);
    return entry.lineNumber >= startLine && entry.lineNumber <= endLine;
  }
  return true;
}

export function TimelineView({
  investigation,
  history,
  samples,
  loading,
  bootstrapping,
  settings,
  assistantOpen,
  selectedEventLine,
  initialBucket = null,
  onClearInitialBucket,
  onSelectEventLine,
  onOpenExplorerWithLevel,
  onOpenExplorerAtLine,
  onOpenInvestigation,
  onUpdateStatus,
  onRunSample,
  onNavigate,
  onAskAiAboutEvent,
  onNotify,
}: TimelineViewProps) {
  const [filterMode, setFilterMode] = useState<TimelineFilter>('KEY');
  const [serviceFilter, setServiceFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [activeBucket, setActiveBucket] = useState<TimeSeriesBucket | null>(initialBucket);
  const [visibleLimit, setVisibleLimit] = useState(INITIAL_RENDER_CAP);
  const rowRefs = useRef<Map<number, HTMLButtonElement>>(new Map());

  useEffect(() => {
    setFilterMode('KEY');
    setServiceFilter('ALL');
    setSearchQuery('');
    setActiveBucket(null);
    setVisibleLimit(INITIAL_RENDER_CAP);
  }, [investigation?.id]);

  useEffect(() => {
    if (initialBucket) {
      setActiveBucket(initialBucket);
      setFilterMode('ALL');
      onClearInitialBucket?.();
    }
  }, [initialBucket, onClearInitialBucket]);

  useEffect(() => {
    setVisibleLimit(INITIAL_RENDER_CAP);
  }, [filterMode, serviceFilter, searchQuery, activeBucket]);

  // Only handle Escape when the AI Assistant drawer isn't open above this view
  useEffect(() => {
    if (selectedEventLine === null || assistantOpen) return;
    const onKeyDown = (e: globalThis.KeyboardEvent) => {
      if (e.key === 'Escape') {
        onSelectEventLine(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selectedEventLine, assistantOpen, onSelectEventLine]);

  const timelineEvents = useMemo(() => {
    if (!investigation) return [];
    const q = searchQuery.trim().toLowerCase();

    const filtered = investigation.logEntries.filter((entry) => {
      if (filterMode === 'KEY') {
        if (
          entry.level !== 'FATAL' &&
          entry.level !== 'CRITICAL' &&
          entry.level !== 'ERROR' &&
          entry.level !== 'WARNING'
        ) {
          return false;
        }
      } else if (filterMode === 'CRITICAL') {
        if (entry.level !== 'CRITICAL' && entry.level !== 'FATAL') return false;
      } else if (filterMode === 'INFO') {
        if (entry.level !== 'INFO' && entry.level !== 'DEBUG') return false;
      } else if (filterMode !== 'ALL' && entry.level !== filterMode) {
        return false;
      }

      if (serviceFilter !== 'ALL' && entry.service !== serviceFilter) return false;
      if (activeBucket && !matchesBucket(entry, activeBucket)) return false;

      if (q) {
        const hay = `${entry.lineNumber} ${entry.service} ${entry.level} ${entry.message} ${entry.traceId ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }

      return true;
    });

    if (
      filterMode === 'KEY' &&
      filtered.length === 0 &&
      serviceFilter === 'ALL' &&
      !q &&
      !activeBucket
    ) {
      return investigation.logEntries;
    }

    return filtered;
  }, [investigation, filterMode, serviceFilter, searchQuery, activeBucket]);

  const visibleEvents = useMemo(
    () => timelineEvents.slice(0, visibleLimit),
    [timelineEvents, visibleLimit]
  );

  const selectedEntry = useMemo(() => {
    if (!investigation || selectedEventLine === null) return null;
    return investigation.logEntries.find((e) => e.lineNumber === selectedEventLine) ?? null;
  }, [investigation, selectedEventLine]);

  if (bootstrapping) {
    return <DashboardSkeleton />;
  }

  if (!investigation) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="Incidents"
          description="Chronological incident timeline with raw log context inspection and correlation chains."
        />
        <EmptyState
          title="No active incident selected"
          description="Upload a log file or select a saved investigation to inspect the incident timeline and surrounding raw log lines."
          actionLabel="Upload logs"
          onAction={() => onNavigate('upload')}
          secondaryActionLabel={history.length > 0 ? `Open history (${history.length})` : undefined}
          onSecondaryAction={history.length > 0 ? () => onNavigate('history') : undefined}
        />

        {samples.length > 0 && (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {samples.slice(0, 3).map((sample) => (
              <button
                key={sample.id}
                type="button"
                disabled={loading}
                onClick={() => onRunSample(sample.id)}
                className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 text-left transition-colors hover:border-blue-500 disabled:opacity-50"
              >
                <p className="text-xs font-medium text-blue-600 dark:text-blue-400">
                  {sample.category} · <span className="font-mono tabular-nums text-neutral-500">{sample.lineCount} lines</span>
                </p>
                <p className="mt-1 font-display text-sm font-semibold text-neutral-900 dark:text-white">
                  {sample.title}
                </p>
                <p className="mt-1 text-xs text-neutral-600 dark:text-[#94a0b8] line-clamp-2">
                  {sample.description}
                </p>
              </button>
            ))}
          </div>
        )}
      </div>
    );
  }

  const {
    summary,
    timeSeries,
    anomalies,
    errorClusters,
    rootCauseReport,
    redaction,
    correlationChains,
  } = investigation;
  const criticalTotal = summary.severityCounts.CRITICAL + summary.severityCounts.FATAL;
  const infoDebugTotal = summary.severityCounts.INFO + summary.severityCounts.DEBUG;
  const spikeCount = anomalies.filter((a) => a.isAnomaly).length;

  const selectedListIdx =
    selectedEventLine !== null
      ? timelineEvents.findIndex((e) => e.lineNumber === selectedEventLine)
      : -1;

  const selectAdjacent = (offset: number) => {
    if (timelineEvents.length === 0) return;
    const baseIdx = selectedListIdx >= 0 ? selectedListIdx : 0;
    const nextIdx = Math.max(0, Math.min(timelineEvents.length - 1, baseIdx + offset));
    if (nextIdx >= visibleLimit) {
      setVisibleLimit(nextIdx + 40);
    }
    const targetLine = timelineEvents[nextIdx].lineNumber;
    onSelectEventLine(targetLine);
    rowRefs.current.get(targetLine)?.focus();
  };

  const handleRowKeyDown = (e: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      const nextIdx = Math.min(timelineEvents.length - 1, idx + 1);
      if (nextIdx >= visibleLimit) setVisibleLimit(nextIdx + 40);
      const next = timelineEvents[nextIdx];
      if (next) {
        onSelectEventLine(next.lineNumber);
        rowRefs.current.get(next.lineNumber)?.focus();
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      const prev = timelineEvents[Math.max(0, idx - 1)];
      if (prev) {
        onSelectEventLine(prev.lineNumber);
        rowRefs.current.get(prev.lineNumber)?.focus();
      }
    }
  };

  const healthMeta =
    criticalTotal > 0
      ? { label: 'Critical failures', color: 'text-red-600 dark:text-red-400', Icon: ShieldAlert }
      : summary.severityCounts.ERROR > 0
        ? { label: 'Errors detected', color: 'text-orange-600 dark:text-orange-400', Icon: ShieldAlert }
        : { label: 'Healthy', color: 'text-emerald-600 dark:text-emerald-400', Icon: CheckCircle2 };
  const HealthIcon = healthMeta.Icon;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Incidents"
        description={`Timeline and raw log context for ${investigation.fileName}.`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <StatusToggle value={investigation.status} onChange={onUpdateStatus} />
            <button
              type="button"
              onClick={() => onNavigate('ai-investigation')}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-neutral-200 transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
            >
              AI investigation
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        }
      />

      {/* Incident Hypothesis Bar */}
      <section className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] px-5 py-3.5 space-y-1">
        <div className="flex flex-wrap items-center gap-2 text-xs text-neutral-500 dark:text-[#8693ab]">
          <span className={`inline-flex items-center gap-1.5 font-medium ${healthMeta.color}`}>
            <HealthIcon className="h-3.5 w-3.5" />
            {healthMeta.label}
          </span>
          <span aria-hidden="true">·</span>
          <span className="font-mono tabular-nums">{summary.timeRange.durationLabel}</span>
          <span aria-hidden="true">·</span>
          <span className="font-mono tabular-nums">
            Confidence {rootCauseReport.confidence.score}% ({rootCauseReport.confidence.level})
          </span>
          {redaction.redactionCount > 0 && (
            <>
              <span aria-hidden="true">·</span>
              <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                <ShieldCheck className="h-3.5 w-3.5" />
                {redaction.redactionCount} redacted
              </span>
            </>
          )}
        </div>
        <h2 className="font-display text-base font-semibold text-neutral-900 dark:text-white">
          {rootCauseReport.probableRootCause}
        </h2>
      </section>

      {/* Clickable Summary Cards -> Filtered Log Explorer */}
      <section aria-label="Severity summary" className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
        <MetricCard
          label="Total entries"
          value={summary.totalEntries.toLocaleString()}
          meta="View all logs →"
          onClick={() => onOpenExplorerWithLevel('ALL')}
        />
        <MetricCard
          label="Critical & fatal"
          value={criticalTotal.toLocaleString()}
          meta={`${spikeCount} spike${spikeCount === 1 ? '' : 's'} · Filter →`}
          toneClass="text-red-600 dark:text-red-400"
          hoverBorderClass="hover:border-red-500/70"
          onClick={() => onOpenExplorerWithLevel('CRITICAL')}
        />
        <MetricCard
          label="Errors"
          value={summary.severityCounts.ERROR.toLocaleString()}
          meta={`${summary.errorRatePercent}% rate · Filter →`}
          toneClass="text-orange-600 dark:text-orange-400"
          hoverBorderClass="hover:border-orange-500/70"
          onClick={() => onOpenExplorerWithLevel('ERROR')}
        />
        <MetricCard
          label="Warnings"
          value={summary.severityCounts.WARNING.toLocaleString()}
          meta={`${errorClusters.length} pattern${errorClusters.length === 1 ? '' : 's'} · Filter →`}
          toneClass="text-amber-600 dark:text-amber-400"
          hoverBorderClass="hover:border-amber-500/70"
          onClick={() => onOpenExplorerWithLevel('WARNING')}
        />
        <div className="col-span-2 md:col-span-1">
          <MetricCard
            label="Info & debug"
            value={infoDebugTotal.toLocaleString()}
            meta={`${summary.services.length} service${summary.services.length === 1 ? '' : 's'} · Filter →`}
            onClick={() => onOpenExplorerWithLevel('INFO')}
          />
        </div>
      </section>

      {/* Main Split: Chronological Timeline + Docked Context Panel */}
      <div className="flex flex-col lg:flex-row gap-4 items-start">
        <section
          aria-label="Incident timeline"
          className="w-full min-w-0 flex-1 rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] overflow-hidden"
        >
          {/* Header, Time-Bucket Strip & Filters */}
          <div className="border-b border-[#e3e7ed] dark:border-[#1e2430] px-4 py-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Clock className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
                <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
                  Event stream
                </h3>
                <span className="font-mono text-xs tabular-nums text-neutral-500 dark:text-[#8693ab]">
                  {timelineEvents.length.toLocaleString()} event{timelineEvents.length === 1 ? '' : 's'}
                </span>
              </div>

              {activeBucket && (
                <button
                  type="button"
                  onClick={() => setActiveBucket(null)}
                  className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
                >
                  Clear window ({activeBucket.bucketLabel})
                </button>
              )}
            </div>

            {timeSeries.length > 0 && (
              <ErrorTrendChart
                compact
                timeSeries={timeSeries}
                anomalies={anomalies}
                activeBucketLabel={activeBucket?.bucketLabel ?? null}
                onSelectBucket={(b) =>
                  setActiveBucket((cur) => (cur?.bucketLabel === b.bucketLabel ? null : b))
                }
              />
            )}

            <div className="flex flex-wrap items-center justify-between gap-2.5">
              <div className="flex flex-wrap items-center gap-0.5 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f1f3f6] dark:bg-[#0a0c10] p-0.5">
                {(
                  [
                    { id: 'KEY', label: 'Key events' },
                    { id: 'ALL', label: 'All' },
                    { id: 'CRITICAL', label: 'Critical' },
                    { id: 'ERROR', label: 'Error' },
                    { id: 'WARNING', label: 'Warning' },
                    { id: 'INFO', label: 'Info' },
                  ] as Array<{ id: TimelineFilter; label: string }>
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    aria-pressed={filterMode === tab.id}
                    onClick={() => setFilterMode(tab.id)}
                    className={`rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                      filterMode === tab.id
                        ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                        : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-neutral-100'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div className="flex flex-1 flex-wrap items-center justify-end gap-2 min-w-[220px]">
                <select
                  value={serviceFilter}
                  onChange={(e) => setServiceFilter(e.target.value)}
                  aria-label="Filter timeline by service"
                  className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#0a0c10] px-2.5 py-1.5 text-xs text-neutral-800 dark:text-neutral-200"
                >
                  <option value="ALL">All services ({summary.services.length})</option>
                  {summary.services.map((svc) => (
                    <option key={svc.name} value={svc.name}>
                      {svc.name} ({svc.count})
                    </option>
                  ))}
                </select>

                <div className="relative flex-1 min-w-[160px] max-w-xs">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-neutral-400" />
                  <input
                    type="text"
                    data-search-input="true"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter events..."
                    aria-label="Filter timeline events"
                    className="w-full rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#0a0c10] py-1.5 pl-8 pr-7 font-mono text-xs text-neutral-900 dark:text-[#e6eaf2] placeholder:text-neutral-400 dark:placeholder:text-[#5d687d] focus:border-blue-500 focus:outline-none"
                  />
                  {searchQuery && (
                    <button
                      type="button"
                      onClick={() => setSearchQuery('')}
                      aria-label="Clear timeline search"
                      className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-neutral-400 hover:bg-neutral-200 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* Event Stream */}
          <div className="max-h-[600px] overflow-y-auto divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
            {visibleEvents.length === 0 ? (
              <div className="px-6 py-12 text-center space-y-2">
                <p className="text-sm font-medium text-neutral-900 dark:text-white">
                  No events match these filters
                </p>
                <p className="text-xs text-neutral-500 dark:text-[#8693ab]">
                  Adjust severity, service, time window, or search query to view events.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setFilterMode('KEY');
                    setServiceFilter('ALL');
                    setSearchQuery('');
                    setActiveBucket(null);
                  }}
                  className="mt-2 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-neutral-200 hover:border-blue-500"
                >
                  Reset filters
                </button>
              </div>
            ) : (
              <>
                {visibleEvents.map((ev, idx) => {
                  const isSelected = selectedEventLine === ev.lineNumber;
                  const isFirstFailure = summary.firstFailure?.lineNumber === ev.lineNumber;
                  const sev = SEVERITY_META[ev.level];
                  const prev = idx > 0 ? visibleEvents[idx - 1] : null;
                  let gapLabel: string | null = null;
                  if (
                    prev &&
                    ev.timestampMs !== null &&
                    prev.timestampMs !== null &&
                    ev.timestampMs - prev.timestampMs >= 5000
                  ) {
                    const sec = Math.round((ev.timestampMs - prev.timestampMs) / 1000);
                    gapLabel = sec >= 60 ? `+${Math.round(sec / 60)}m` : `+${sec}s`;
                  }

                  return (
                    <button
                      key={ev.lineNumber}
                      ref={(el) => {
                        if (el) rowRefs.current.set(ev.lineNumber, el);
                        else rowRefs.current.delete(ev.lineNumber);
                      }}
                      type="button"
                      onClick={() => onSelectEventLine(ev.lineNumber)}
                      onKeyDown={(e) => handleRowKeyDown(e, idx)}
                      aria-current={isSelected ? 'true' : undefined}
                      className={`flex w-full items-start gap-3 px-4 py-3 text-left transition-colors duration-100 focus-visible:outline-offset-[-2px] ${
                        isSelected
                          ? 'bg-blue-500/12 dark:bg-blue-500/14'
                          : 'hover:bg-[#f9fafb] dark:hover:bg-[#141821]'
                      }`}
                    >
                      <div className="w-16 shrink-0 pt-0.5 font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#8693ab]">
                        <div>{formatTime(ev.timestamp, settings.timestampFormat)}</div>
                        {gapLabel && (
                          <div className="text-[10px] text-neutral-400 dark:text-[#5d687d]">
                            {gapLabel}
                          </div>
                        )}
                      </div>

                      <div className="flex flex-col items-center pt-1.5 shrink-0" aria-hidden="true">
                        <span
                          className={`h-2.5 w-2.5 rounded-full ${sev.barClass} ${
                            isSelected
                              ? 'ring-2 ring-blue-500 ring-offset-2 ring-offset-white dark:ring-offset-[#10131a]'
                              : ''
                          }`}
                        />
                      </div>

                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                          <span className={`font-semibold ${sev.textClass}`}>{ev.level}</span>
                          <span className="text-neutral-400 dark:text-neutral-600" aria-hidden="true">
                            ·
                          </span>
                          <span className="text-neutral-700 dark:text-[#c7d0e0]">{ev.service}</span>
                          {isFirstFailure && (
                            <>
                              <span className="text-neutral-400 dark:text-neutral-600" aria-hidden="true">
                                ·
                              </span>
                              <span className="font-medium text-red-600 dark:text-red-400">
                                First failure
                              </span>
                            </>
                          )}
                          {ev.traceId && (
                            <>
                              <span className="text-neutral-400 dark:text-neutral-600" aria-hidden="true">
                                ·
                              </span>
                              <span className="truncate max-w-[140px] text-neutral-500 dark:text-[#7a869e]">
                                {ev.traceId}
                              </span>
                            </>
                          )}
                        </div>
                        <p className="font-mono text-xs leading-relaxed text-neutral-900 dark:text-[#e6eaf2] break-words">
                          {ev.message}
                        </p>
                        {ev.stackTrace && (
                          <p className="font-mono text-[11px] text-neutral-500 dark:text-[#7a869e]">
                            Includes stack trace — click to inspect
                          </p>
                        )}
                      </div>

                      <span className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#7a869e] whitespace-nowrap shrink-0 pt-0.5">
                        L{ev.lineNumber}
                      </span>
                    </button>
                  );
                })}

                {timelineEvents.length > visibleLimit && (
                  <div className="flex items-center justify-between gap-3 bg-[#f9fafb] dark:bg-[#0d1016] px-4 py-3 text-xs text-neutral-500 dark:text-[#8693ab]">
                    <span className="font-mono tabular-nums">
                      Showing {visibleEvents.length} of {timelineEvents.length.toLocaleString()} events
                    </span>
                    <button
                      type="button"
                      onClick={() => setVisibleLimit((l) => l + 150)}
                      className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-3 py-1 text-xs font-medium text-neutral-800 dark:text-neutral-200 hover:border-blue-500"
                    >
                      Load 150 more
                    </button>
                  </div>
                )}
              </>
            )}
          </div>
        </section>

        {/* Docked Side Context Panel (lg+) */}
        {selectedEntry && (
          <aside
            aria-label="Selected event log context"
            className="hidden lg:block w-[420px] xl:w-[460px] shrink-0 rounded-lg border border-[#e3e7ed] dark:border-[#232936] overflow-hidden max-h-[760px] sticky top-[72px]"
          >
            <EventContextPanel
              entry={selectedEntry}
              allEntries={investigation.logEntries}
              correlationChains={correlationChains}
              settings={settings}
              onSelectLine={(ln) => onSelectEventLine(ln)}
              onClose={() => onSelectEventLine(null)}
              onOpenInExplorer={onOpenExplorerAtLine}
              onAskAiAboutEvent={onAskAiAboutEvent}
              hasPrev={selectedListIdx > 0}
              hasNext={selectedListIdx >= 0 && selectedListIdx < timelineEvents.length - 1}
              onPrev={() => selectAdjacent(-1)}
              onNext={() => selectAdjacent(1)}
              onNotify={onNotify}
            />
          </aside>
        )}

        {/* Mobile/Tablet Slide-over Context Panel (< lg) */}
        {selectedEntry && (
          <div
            className="fixed inset-0 z-40 flex justify-end lg:hidden"
            role="dialog"
            aria-modal="true"
            aria-label="Selected event log context"
          >
            <button
              type="button"
              aria-label="Close event context"
              onClick={() => onSelectEventLine(null)}
              className="fixed inset-0 bg-black/55"
            />
            <aside className="animate-drawer-in relative z-10 h-full w-full max-w-md border-l border-[#e3e7ed] dark:border-[#232936] shadow-2xl">
              <EventContextPanel
                entry={selectedEntry}
                allEntries={investigation.logEntries}
                correlationChains={correlationChains}
                settings={settings}
                onSelectLine={(ln) => onSelectEventLine(ln)}
                onClose={() => onSelectEventLine(null)}
                onOpenInExplorer={onOpenExplorerAtLine}
                onAskAiAboutEvent={onAskAiAboutEvent}
                hasPrev={selectedListIdx > 0}
                hasNext={selectedListIdx >= 0 && selectedListIdx < timelineEvents.length - 1}
                onPrev={() => selectAdjacent(-1)}
                onNext={() => selectAdjacent(1)}
                onNotify={onNotify}
              />
            </aside>
          </div>
        )}
      </div>

      {/* Saved Incidents Switcher */}
      {history.length > 1 && (
        <section className="space-y-2.5 pt-1">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-xs font-semibold text-neutral-700 dark:text-[#b4bfd3]">
              Switch incident
            </h2>
            <button
              type="button"
              onClick={() => onNavigate('history')}
              className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
            >
              View all ({history.length})
            </button>
          </div>
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 xl:grid-cols-4">
            {history.slice(0, 4).map((item) => {
              const isCurrent = item.id === investigation.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onOpenInvestigation(item.id)}
                  className={`flex items-center justify-between gap-2.5 rounded-lg border px-3.5 py-2.5 text-left transition-colors ${
                    isCurrent
                      ? 'border-blue-500/60 bg-blue-500/8'
                      : 'border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] hover:border-[#cfd6e1] dark:hover:border-[#2f3747]'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 text-xs font-medium text-neutral-900 dark:text-white">
                      <FileText className="h-3.5 w-3.5 shrink-0 text-neutral-400" />
                      <span className="truncate font-mono">{item.fileName}</span>
                    </div>
                    <p className="mt-0.5 font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#8693ab]">
                      {item.errorCount} err · {item.criticalCount} crit ·{' '}
                      <span className="capitalize">{item.status}</span>
                    </p>
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
