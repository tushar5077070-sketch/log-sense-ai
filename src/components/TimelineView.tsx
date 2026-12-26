import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import {
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  FileText,
  Search,
  ShieldAlert,
  ShieldCheck,
  Upload,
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
import { EventContextPanel } from './EventContextPanel';
import { DashboardSkeleton } from './Skeletons';

interface TimelineViewProps {
  investigation: InvestigationRecord | null;
  history: InvestigationListItem[];
  samples: SampleLogMeta[];
  loading: boolean;
  bootstrapping: boolean;
  settings: WorkspaceSettings;
  selectedEventLine: number | null;
  onSelectEventLine: (lineNumber: number | null) => void;
  onOpenExplorerWithLevel: (level: 'ALL' | LogLevel) => void;
  onOpenExplorerAtLine: (lineNumber: number) => void;
  onOpenInvestigation: (id: string) => void;
  onUpdateStatus: (status: InvestigationStatus) => void;
  onRunSample: (sampleId: string) => void;
  onNavigate: (tab: string) => void;
  onAskAiAboutEvent: (entry: ParsedLogEntry) => void;
}

type TimelineFilter = 'KEY' | 'ALL' | 'CRITICAL' | 'ERROR' | 'WARNING' | 'INFO';

const LEVEL_TEXT_CLASS: Record<LogLevel, string> = {
  FATAL: 'text-rose-600 dark:text-rose-400',
  CRITICAL: 'text-red-600 dark:text-red-400',
  ERROR: 'text-orange-600 dark:text-orange-400',
  WARNING: 'text-amber-600 dark:text-amber-400',
  INFO: 'text-emerald-600 dark:text-emerald-400',
  DEBUG: 'text-sky-600 dark:text-sky-400',
  UNKNOWN: 'text-neutral-500 dark:text-neutral-400',
};

const LEVEL_BAR_BG: Record<LogLevel, string> = {
  FATAL: 'bg-rose-500',
  CRITICAL: 'bg-red-500',
  ERROR: 'bg-orange-500',
  WARNING: 'bg-amber-500',
  INFO: 'bg-neutral-400 dark:bg-neutral-600',
  DEBUG: 'bg-sky-500/70',
  UNKNOWN: 'bg-neutral-400 dark:bg-neutral-600',
};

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
  const iso = new Date(ms).toISOString();
  return iso.slice(11, 19);
}

export function TimelineView({
  investigation,
  history,
  samples,
  loading,
  bootstrapping,
  settings,
  selectedEventLine,
  onSelectEventLine,
  onOpenExplorerWithLevel,
  onOpenExplorerAtLine,
  onOpenInvestigation,
  onUpdateStatus,
  onRunSample,
  onNavigate,
  onAskAiAboutEvent,
}: TimelineViewProps) {
  const [filterMode, setFilterMode] = useState<TimelineFilter>('KEY');
  const [serviceFilter, setServiceFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [activeBucket, setActiveBucket] = useState<TimeSeriesBucket | null>(null);
  const rowRefs = useRef<Map<number, HTMLButtonElement>>(new Map());

  // Reset timeline filters when switching investigations
  useEffect(() => {
    setFilterMode('KEY');
    setServiceFilter('ALL');
    setSearchQuery('');
    setActiveBucket(null);
  }, [investigation?.id]);

  // Close event panel on Escape when focus is on main workspace
  useEffect(() => {
    if (selectedEventLine === null) return;
    const onKeyDown = (e: globalThis.KeyboardEvent) => {
      if (e.key === 'Escape') {
        onSelectEventLine(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selectedEventLine, onSelectEventLine]);

  const timelineEvents = useMemo(() => {
    if (!investigation) return [];
    const q = searchQuery.trim().toLowerCase();
    const bucketStart = activeBucket ? Date.parse(activeBucket.startTime) : NaN;
    const bucketEnd = activeBucket ? Date.parse(activeBucket.endTime) : NaN;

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

      if (
        activeBucket &&
        !Number.isNaN(bucketStart) &&
        !Number.isNaN(bucketEnd) &&
        entry.timestampMs !== null
      ) {
        if (entry.timestampMs < bucketStart || entry.timestampMs > bucketEnd) return false;
      }

      if (q) {
        const hay = `${entry.lineNumber} ${entry.service} ${entry.level} ${entry.message} ${entry.traceId ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }

      return true;
    });

    // If KEY filter yields nothing on a completely healthy log file, show all entries gracefully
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

  const selectedEntry = useMemo(() => {
    if (!investigation || selectedEventLine === null) return null;
    return investigation.logEntries.find((e) => e.lineNumber === selectedEventLine) ?? null;
  }, [investigation, selectedEventLine]);

  if (bootstrapping) {
    return <DashboardSkeleton />;
  }

  if (!investigation) {
    return (
      <div className="space-y-8">
        <div className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-8 space-y-5">
          <div className="max-w-2xl space-y-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-neutral-900 dark:text-white">
              Inspect application failures from first signal to root cause
            </h1>
            <p className="text-sm leading-relaxed text-neutral-600 dark:text-neutral-300">
              Upload a <span className="font-mono text-neutral-900 dark:text-neutral-100">.log</span>,{' '}
              <span className="font-mono text-neutral-900 dark:text-neutral-100">.txt</span>, or{' '}
              <span className="font-mono text-neutral-900 dark:text-neutral-100">.csv</span> file to
              build an interactive incident timeline, inspect surrounding raw log context, and ask grounded questions in the AI assistant drawer.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <button
              type="button"
              onClick={() => onNavigate('upload')}
              className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
            >
              <Upload className="h-4 w-4" />
              Upload log file
            </button>
            {history.length > 0 && (
              <button
                type="button"
                onClick={() => onNavigate('history')}
                className="inline-flex items-center gap-2 rounded-md border border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#1b1f27] px-4 py-2 text-sm font-medium text-neutral-800 dark:text-neutral-200 transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
              >
                Open saved ({history.length})
              </button>
            )}
          </div>
        </div>

        <section className="space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-neutral-900 dark:text-white">
              Try a sample incident
            </h2>
            <p className="mt-0.5 text-xs text-neutral-600 dark:text-neutral-400">
              Run a realistic log dataset through parsing, error clustering, correlation, and root cause analysis.
            </p>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {samples.map((sample) => (
              <button
                key={sample.id}
                type="button"
                disabled={loading}
                onClick={() => onRunSample(sample.id)}
                className="group flex flex-col justify-between rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-4 text-left transition-colors hover:border-blue-500 disabled:opacity-50"
              >
                <div className="space-y-1.5">
                  <div className="flex items-center gap-2 text-xs text-neutral-500 dark:text-neutral-400">
                    <span className="font-medium text-blue-600 dark:text-blue-400">
                      {sample.category}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">{sample.lineCount} lines</span>
                  </div>
                  <h3 className="text-sm font-semibold text-neutral-900 dark:text-white">
                    {sample.title}
                  </h3>
                  <p className="text-xs leading-relaxed text-neutral-600 dark:text-neutral-400">
                    {sample.description}
                  </p>
                </div>
                <div className="mt-3.5 flex items-center justify-between border-t border-neutral-200 dark:border-[#222732] pt-2.5 text-xs">
                  <span className="truncate font-mono text-[11px] text-neutral-500 max-w-[180px]">
                    {sample.fileName}
                  </span>
                  <span className="inline-flex items-center gap-1 font-medium text-blue-600 dark:text-blue-400 group-hover:translate-x-0.5 transition-transform whitespace-nowrap shrink-0">
                    Analyze
                    <ArrowUpRight className="h-3.5 w-3.5" />
                  </span>
                </div>
              </button>
            ))}
          </div>
        </section>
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
  const anomalyBuckets = new Set(
    anomalies.filter((a) => a.isAnomaly).map((a) => a.bucketLabel)
  );
  const maxBucketTotal = Math.max(
    1,
    ...timeSeries.map((b) =>
      Math.max(b.totalCount, b.errorCount + b.criticalCount + b.warningCount)
    )
  );

  const selectedListIdx =
    selectedEventLine !== null
      ? timelineEvents.findIndex((e) => e.lineNumber === selectedEventLine)
      : -1;

  const selectAdjacent = (offset: number) => {
    if (timelineEvents.length === 0) return;
    const baseIdx = selectedListIdx >= 0 ? selectedListIdx : 0;
    const nextIdx = Math.max(0, Math.min(timelineEvents.length - 1, baseIdx + offset));
    const targetLine = timelineEvents[nextIdx].lineNumber;
    onSelectEventLine(targetLine);
    rowRefs.current.get(targetLine)?.focus();
  };

  const handleRowKeyDown = (e: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      const next = timelineEvents[Math.min(timelineEvents.length - 1, idx + 1)];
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
      {/* Compact Incident Summary Header */}
      <section className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] px-5 py-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 max-w-3xl space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs text-neutral-500 dark:text-neutral-400">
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
            <h1 className="text-lg font-semibold tracking-tight text-neutral-900 dark:text-white">
              {rootCauseReport.probableRootCause}
            </h1>
            <p className="text-xs leading-relaxed text-neutral-600 dark:text-neutral-400">
              {rootCauseReport.executiveSummary}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <div
              role="group"
              aria-label="Investigation status"
              className="flex items-center gap-0.5 rounded-md border border-neutral-200 dark:border-[#262b36] bg-neutral-100 dark:bg-[#0f1115] p-0.5"
            >
              {(['open', 'investigating', 'resolved'] as InvestigationStatus[]).map((status) => (
                <button
                  key={status}
                  type="button"
                  aria-pressed={investigation.status === status}
                  onClick={() => onUpdateStatus(status)}
                  className={`rounded px-2.5 py-1 text-xs font-medium capitalize transition-colors whitespace-nowrap ${
                    investigation.status === status
                      ? 'bg-white dark:bg-[#222732] text-neutral-900 dark:text-white shadow-xs'
                      : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-neutral-200'
                  }`}
                >
                  {status}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => onNavigate('root-cause')}
              className="inline-flex items-center gap-1.5 rounded-md border border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#1b1f27] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-neutral-200 transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
            >
              Full analysis
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </section>

      {/* Clickable Summary Cards -> Open Filtered Logs */}
      <section aria-label="Log severity summary" className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
        <button
          type="button"
          onClick={() => onOpenExplorerWithLevel('ALL')}
          className="group rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-4 text-left transition-colors hover:border-blue-500"
        >
          <p className="text-xs text-neutral-500 dark:text-neutral-400">Total entries</p>
          <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-neutral-900 dark:text-white">
            {summary.totalEntries.toLocaleString()}
          </p>
          <p className="mt-1 text-[11px] text-neutral-500 group-hover:text-blue-600 dark:group-hover:text-blue-400 transition-colors">
            View all logs →
          </p>
        </button>

        <button
          type="button"
          onClick={() => onOpenExplorerWithLevel('CRITICAL')}
          className="group rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-4 text-left transition-colors hover:border-red-500"
        >
          <p className="text-xs text-neutral-500 dark:text-neutral-400">Critical &amp; fatal</p>
          <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-red-600 dark:text-red-400">
            {criticalTotal.toLocaleString()}
          </p>
          <p className="mt-1 text-[11px] font-mono tabular-nums text-neutral-500 group-hover:text-red-600 dark:group-hover:text-red-400 transition-colors">
            {spikeCount} spike{spikeCount === 1 ? '' : 's'} · Filter →
          </p>
        </button>

        <button
          type="button"
          onClick={() => onOpenExplorerWithLevel('ERROR')}
          className="group rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-4 text-left transition-colors hover:border-orange-500"
        >
          <p className="text-xs text-neutral-500 dark:text-neutral-400">Errors</p>
          <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-orange-600 dark:text-orange-400">
            {summary.severityCounts.ERROR.toLocaleString()}
          </p>
          <p className="mt-1 text-[11px] font-mono tabular-nums text-neutral-500 group-hover:text-orange-600 dark:group-hover:text-orange-400 transition-colors">
            {summary.errorRatePercent}% rate · Filter →
          </p>
        </button>

        <button
          type="button"
          onClick={() => onOpenExplorerWithLevel('WARNING')}
          className="group rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-4 text-left transition-colors hover:border-amber-500"
        >
          <p className="text-xs text-neutral-500 dark:text-neutral-400">Warnings</p>
          <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-amber-600 dark:text-amber-400">
            {summary.severityCounts.WARNING.toLocaleString()}
          </p>
          <p className="mt-1 text-[11px] font-mono tabular-nums text-neutral-500 group-hover:text-amber-600 dark:group-hover:text-amber-400 transition-colors">
            {errorClusters.length} pattern{errorClusters.length === 1 ? '' : 's'} · Filter →
          </p>
        </button>

        <button
          type="button"
          onClick={() => onOpenExplorerWithLevel('INFO')}
          className="group col-span-2 md:col-span-1 rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-4 text-left transition-colors hover:border-blue-500"
        >
          <p className="text-xs text-neutral-500 dark:text-neutral-400">Info &amp; debug</p>
          <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-neutral-800 dark:text-neutral-200">
            {infoDebugTotal.toLocaleString()}
          </p>
          <p className="mt-1 text-[11px] font-mono tabular-nums text-neutral-500 group-hover:text-blue-600 dark:group-hover:text-blue-400 transition-colors">
            {summary.services.length} service{summary.services.length === 1 ? '' : 's'} · Filter →
          </p>
        </button>
      </section>

      {/* Main Split Workspace: Incident Timeline + Docked Event Context Side Panel */}
      <div className="flex flex-col lg:flex-row gap-4 items-start">
        <section
          aria-label="Incident timeline"
          className="w-full min-w-0 flex-1 rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] overflow-hidden"
        >
          {/* Timeline Header + Compact Distribution Strip */}
          <div className="border-b border-neutral-200 dark:border-[#262b36] px-4 py-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <Clock className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
                <h2 className="text-sm font-semibold text-neutral-900 dark:text-white">
                  Incident timeline
                </h2>
                <span className="font-mono text-xs tabular-nums text-neutral-500 dark:text-neutral-400">
                  {timelineEvents.length} event{timelineEvents.length === 1 ? '' : 's'}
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

            {/* Interactive Mini Time-Bucket Bar */}
            {timeSeries.length > 0 && (
              <div className="space-y-1.5">
                <div
                  className="flex h-12 items-end gap-1 rounded-md border border-neutral-200 dark:border-[#222732] bg-neutral-50 dark:bg-[#0f1115] px-2 pt-2 pb-1"
                  role="group"
                  aria-label="Filter timeline by time bucket"
                >
                  {timeSeries.map((bucket, idx) => {
                    const isActive = activeBucket?.bucketLabel === bucket.bucketLabel;
                    const isSpike = anomalyBuckets.has(bucket.bucketLabel);
                    const critH = (bucket.criticalCount / maxBucketTotal) * 100;
                    const errH = (bucket.errorCount / maxBucketTotal) * 100;
                    const warnH = (bucket.warningCount / maxBucketTotal) * 100;
                    const infoH = (bucket.infoCount / maxBucketTotal) * 100;
                    return (
                      <button
                        key={`${bucket.bucketLabel}-${idx}`}
                        type="button"
                        onClick={() => setActiveBucket(isActive ? null : bucket)}
                        title={`${bucket.bucketLabel}: ${bucket.criticalCount} critical, ${bucket.errorCount} error, ${bucket.warningCount} warning${isSpike ? ' (spike)' : ''}`}
                        aria-label={`Filter to ${bucket.bucketLabel}`}
                        aria-pressed={isActive}
                        className={`flex h-full flex-1 flex-col justify-end rounded-xs px-0.5 transition-colors ${
                          isActive
                            ? 'bg-blue-500/20 ring-1 ring-blue-500'
                            : 'hover:bg-neutral-200/70 dark:hover:bg-[#1b1f27]'
                        }`}
                      >
                        {critH > 0 && (
                          <div
                            className="w-full bg-red-500"
                            style={{ height: `${Math.max(8, critH)}%` }}
                          />
                        )}
                        {errH > 0 && (
                          <div
                            className="w-full bg-orange-500"
                            style={{ height: `${Math.max(6, errH)}%` }}
                          />
                        )}
                        {warnH > 0 && (
                          <div
                            className="w-full bg-amber-500"
                            style={{ height: `${Math.max(5, warnH)}%` }}
                          />
                        )}
                        {infoH > 0 && (
                          <div
                            className="w-full bg-neutral-300 dark:bg-neutral-700"
                            style={{ height: `${Math.max(4, infoH)}%` }}
                          />
                        )}
                      </button>
                    );
                  })}
                </div>
                <div className="flex items-center justify-between font-mono text-[10px] tabular-nums text-neutral-500 dark:text-neutral-400">
                  <span>{timeSeries[0]?.bucketLabel}</span>
                  <span>Click a bar to focus that time window</span>
                  <span>{timeSeries[timeSeries.length - 1]?.bucketLabel}</span>
                </div>
              </div>
            )}

            {/* Filters Row */}
            <div className="flex flex-wrap items-center justify-between gap-2.5">
              <div className="flex flex-wrap items-center gap-0.5 rounded-md border border-neutral-200 dark:border-[#262b36] bg-neutral-100 dark:bg-[#0f1115] p-0.5">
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
                        ? 'bg-white dark:bg-[#222732] text-neutral-900 dark:text-white shadow-xs'
                        : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-neutral-200'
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
                  className="rounded-md border border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#0f1115] px-2.5 py-1.5 text-xs text-neutral-800 dark:text-neutral-200"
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
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Filter events..."
                    aria-label="Filter timeline events"
                    className="w-full rounded-md border border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#0f1115] py-1.5 pl-8 pr-2.5 font-mono text-xs text-neutral-900 dark:text-neutral-100 placeholder:text-neutral-400 dark:placeholder:text-neutral-500"
                  />
                </div>
              </div>
            </div>
          </div>

          {/* Chronological Timeline Stream */}
          <div className="max-h-[600px] overflow-y-auto divide-y divide-neutral-200 dark:divide-[#222732]">
            {timelineEvents.length === 0 ? (
              <div className="px-6 py-12 text-center space-y-2">
                <p className="text-sm font-medium text-neutral-900 dark:text-white">
                  No timeline events match these filters
                </p>
                <p className="text-xs text-neutral-600 dark:text-neutral-400">
                  Adjust the severity, service, time window, or search query to view matching log entries.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setFilterMode('KEY');
                    setServiceFilter('ALL');
                    setSearchQuery('');
                    setActiveBucket(null);
                  }}
                  className="mt-2 rounded-md border border-neutral-300 dark:border-[#2e3442] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-neutral-200 hover:border-blue-500"
                >
                  Reset filters
                </button>
              </div>
            ) : (
              timelineEvents.map((ev, idx) => {
                const isSelected = selectedEventLine === ev.lineNumber;
                const isFirstFailure = summary.firstFailure?.lineNumber === ev.lineNumber;
                const prev = idx > 0 ? timelineEvents[idx - 1] : null;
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
                    className={`flex w-full items-start gap-3 px-4 py-3 text-left transition-colors focus-visible:outline-offset-[-2px] ${
                      isSelected
                        ? 'bg-blue-500/12 dark:bg-blue-500/15'
                        : 'hover:bg-neutral-50 dark:hover:bg-[#1b1f27]'
                    }`}
                  >
                    {/* Timestamp column */}
                    <div className="w-16 shrink-0 pt-0.5 font-mono text-[11px] tabular-nums text-neutral-500 dark:text-neutral-400">
                      <div>{formatTime(ev.timestamp, settings.timestampFormat)}</div>
                      {gapLabel && (
                        <div className="text-[10px] text-neutral-400 dark:text-neutral-500">
                          {gapLabel}
                        </div>
                      )}
                    </div>

                    {/* Vertical timeline marker */}
                    <div className="flex flex-col items-center pt-1.5 shrink-0" aria-hidden="true">
                      <span
                        className={`h-2.5 w-2.5 rounded-full ${LEVEL_BAR_BG[ev.level]} ${
                          isSelected ? 'ring-2 ring-blue-500 ring-offset-2 ring-offset-white dark:ring-offset-[#161920]' : ''
                        }`}
                      />
                    </div>

                    {/* Event detail */}
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                        <span className={`font-semibold ${LEVEL_TEXT_CLASS[ev.level]}`}>
                          {ev.level}
                        </span>
                        <span className="text-neutral-400 dark:text-neutral-600" aria-hidden="true">
                          ·
                        </span>
                        <span className="text-neutral-700 dark:text-neutral-300">{ev.service}</span>
                        {isFirstFailure && (
                          <>
                            <span className="text-neutral-400 dark:text-neutral-600" aria-hidden="true">
                              ·
                            </span>
                            <span className="text-red-600 dark:text-red-400 font-medium">
                              First failure
                            </span>
                          </>
                        )}
                        {ev.traceId && (
                          <>
                            <span className="text-neutral-400 dark:text-neutral-600" aria-hidden="true">
                              ·
                            </span>
                            <span className="text-neutral-500 truncate max-w-[140px]">
                              {ev.traceId}
                            </span>
                          </>
                        )}
                      </div>
                      <p className="font-mono text-xs leading-relaxed text-neutral-900 dark:text-neutral-100 break-words">
                        {ev.message}
                      </p>
                      {ev.stackTrace && (
                        <p className="font-mono text-[11px] text-neutral-500 dark:text-neutral-400">
                          Includes stack trace — click to inspect
                        </p>
                      )}
                    </div>

                    <span className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-neutral-400 whitespace-nowrap shrink-0 pt-0.5">
                      L{ev.lineNumber}
                    </span>
                  </button>
                );
              })
            )}
          </div>
        </section>

        {/* Docked Side Panel on Desktop (lg+) */}
        {selectedEntry && (
          <aside
            aria-label="Selected event log context"
            className="hidden lg:block w-[420px] xl:w-[460px] shrink-0 rounded-lg border border-neutral-200 dark:border-[#262b36] overflow-hidden max-h-[760px] sticky top-[72px]"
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
            />
          </aside>
        )}

        {/* Responsive Slide-over Side Panel on Mobile/Tablet (< lg) */}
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
              className="fixed inset-0 bg-black/50"
            />
            <aside className="relative z-10 h-full w-full max-w-md border-l border-neutral-200 dark:border-[#262b36] shadow-2xl">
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
              />
            </aside>
          </div>
        )}
      </div>

      {/* Switch Saved Investigations */}
      {history.length > 1 && (
        <section className="space-y-2.5 pt-2">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold text-neutral-700 dark:text-neutral-300">
              Recent investigations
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
                      : 'border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] hover:border-neutral-400 dark:hover:border-[#3b4252]'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 text-xs font-medium text-neutral-900 dark:text-neutral-100">
                      <FileText className="h-3.5 w-3.5 shrink-0 text-neutral-400" />
                      <span className="truncate font-mono">{item.fileName}</span>
                    </div>
                    <p className="mt-0.5 font-mono text-[11px] tabular-nums text-neutral-500 dark:text-neutral-400">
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
