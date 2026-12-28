import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import {
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  FileText,
  GitBranch,
  Link2,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  formatDurationMs,
  reconstructIncidentTimeline,
} from '../lib/timelineReconstructor';
import type {
  InvestigationListItem,
  InvestigationRecord,
  InvestigationStatus,
  LogLevel,
  ParsedLogEntry,
  SampleLogMeta,
  TimeSeriesBucket,
  TimelineEventNode,
  TimelineRelationship,
  WorkspaceSettings,
} from '../types/logsense';
import { ErrorTrendChart } from './Charts';
import { EventContextPanel } from './EventContextPanel';
import { DashboardSkeleton } from './Skeletons';
import {
  EVIDENCE_TIER_META,
  HIGHLIGHT_LABELS,
  TimelineCascadesCard,
  TimelineExportMenu,
  TimelineInsightsStrip,
  TimelineQualityGapsCard,
} from './TimelineReconstructionPanel';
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

type TimelineFilter = 'KEY' | 'HIGHLIGHTS' | 'ALL' | 'CRITICAL' | 'ERROR' | 'WARNING' | 'UNTIMED';
type TimelineViewMode = 'reconstructed' | 'raw';

const INITIAL_RENDER_CAP = 100;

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

function nodeMatchesBucket(node: TimelineEventNode, bucket: TimeSeriesBucket): boolean {
  return node.originalEntries.some((entry) => matchesBucket(entry, bucket));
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
  const [viewMode, setViewMode] = useState<TimelineViewMode>('reconstructed');
  const [filterMode, setFilterMode] = useState<TimelineFilter>('KEY');
  const [serviceFilter, setServiceFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [activeBucket, setActiveBucket] = useState<TimeSeriesBucket | null>(initialBucket);
  const [visibleLimit, setVisibleLimit] = useState(INITIAL_RENDER_CAP);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const rowRefs = useRef<Map<number, HTMLButtonElement>>(new Map());
  const nodeRefs = useRef<Map<string, HTMLDivElement>>(new Map());

  const timeline = useMemo(() => {
    if (!investigation) return null;
    return (
      investigation.reconstructedTimeline ??
      reconstructIncidentTimeline(investigation.logEntries, investigation.anomalies)
    );
  }, [investigation]);

  // Reset filters and auto-expand the earliest failure on investigation load
  useEffect(() => {
    setFilterMode('KEY');
    setServiceFilter('ALL');
    setSearchQuery('');
    setActiveBucket(null);
    setVisibleLimit(INITIAL_RENDER_CAP);
    if (timeline?.earliestFailure) {
      setExpandedIds(new Set([timeline.earliestFailure.eventId]));
    } else if (timeline?.earliestWarning) {
      setExpandedIds(new Set([timeline.earliestWarning.eventId]));
    } else {
      setExpandedIds(new Set());
    }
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
  }, [filterMode, serviceFilter, searchQuery, activeBucket, viewMode]);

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

  // Relationship lookup maps by eventId for instant inline badges
  const relationsByEvent = useMemo(() => {
    const incoming = new Map<string, TimelineRelationship[]>();
    const outgoing = new Map<string, TimelineRelationship[]>();
    if (!timeline) return { incoming, outgoing };
    for (const rel of timeline.relationships) {
      const inList = incoming.get(rel.targetEventId) ?? [];
      inList.push(rel);
      incoming.set(rel.targetEventId, inList);
      const outList = outgoing.get(rel.sourceEventId) ?? [];
      outList.push(rel);
      outgoing.set(rel.sourceEventId, outList);
    }
    return { incoming, outgoing };
  }, [timeline]);

  const filteredNodes = useMemo(() => {
    if (!timeline) return [];
    const q = searchQuery.trim().toLowerCase();

    const filtered = timeline.events.filter((node) => {
      if (filterMode === 'KEY') {
        if (
          node.level !== 'FATAL' &&
          node.level !== 'CRITICAL' &&
          node.level !== 'ERROR' &&
          node.level !== 'WARNING' &&
          !node.highlights.includes('recovery-signal')
        ) {
          return false;
        }
      } else if (filterMode === 'HIGHLIGHTS') {
        if (
          !node.highlights.some((h) =>
            [
              'earliest-warning',
              'earliest-failure',
              'critical-onset',
              'cascade-origin',
              'cascade-impact',
              'anomaly-spike',
              'recovery-signal',
            ].includes(h)
          )
        ) {
          return false;
        }
      } else if (filterMode === 'CRITICAL') {
        if (node.level !== 'CRITICAL' && node.level !== 'FATAL') return false;
      } else if (filterMode === 'ERROR') {
        if (node.level !== 'ERROR') return false;
      } else if (filterMode === 'WARNING') {
        if (node.level !== 'WARNING') return false;
      } else if (filterMode === 'UNTIMED') {
        if (!node.hasMissingTimestamp) return false;
      }

      if (serviceFilter !== 'ALL' && !node.servicesInvolved.includes(serviceFilter)) {
        return false;
      }
      if (activeBucket && !nodeMatchesBucket(node, activeBucket)) return false;

      if (q) {
        const hay = `${node.service} ${node.level} ${node.title} ${node.summary} ${node.traceIds.join(' ')} ${node.errorCodes.join(' ')} ${node.lineNumbers.join(' ')}`.toLowerCase();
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
      return timeline.events;
    }

    return filtered;
  }, [timeline, filterMode, serviceFilter, searchQuery, activeBucket]);

  const rawTimelineEvents = useMemo(() => {
    if (!investigation) return [];
    const q = searchQuery.trim().toLowerCase();

    const filtered = investigation.logEntries.filter((entry) => {
      if (filterMode === 'KEY' || filterMode === 'HIGHLIGHTS') {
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
      } else if (filterMode === 'ERROR') {
        if (entry.level !== 'ERROR') return false;
      } else if (filterMode === 'WARNING') {
        if (entry.level !== 'WARNING') return false;
      } else if (filterMode === 'UNTIMED') {
        if (entry.timestampMs !== null) return false;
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

  const visibleNodes = useMemo(
    () => filteredNodes.slice(0, visibleLimit),
    [filteredNodes, visibleLimit]
  );

  const visibleRawEvents = useMemo(
    () => rawTimelineEvents.slice(0, visibleLimit),
    [rawTimelineEvents, visibleLimit]
  );

  const selectedEntry = useMemo(() => {
    if (!investigation || selectedEventLine === null) return null;
    return investigation.logEntries.find((e) => e.lineNumber === selectedEventLine) ?? null;
  }, [investigation, selectedEventLine]);

  if (bootstrapping) {
    return <DashboardSkeleton />;
  }

  if (!investigation || !timeline) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="Incidents"
          description="Chronological incident timeline reconstruction with grouped events, cascading failures, and raw log context."
        />
        <EmptyState
          title="No active incident selected"
          description="Upload a log file or select a saved investigation to reconstruct the chronological incident timeline and inspect original log entries."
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

  const jumpToEvent = (eventId: string, lineNumber: number) => {
    setViewMode('reconstructed');
    if (!filteredNodes.some((n) => n.id === eventId)) {
      setFilterMode('ALL');
      setServiceFilter('ALL');
      setSearchQuery('');
      setActiveBucket(null);
    }
    const targetIdx = timeline.events.findIndex((n) => n.id === eventId);
    if (targetIdx >= visibleLimit) {
      setVisibleLimit(targetIdx + 40);
    }
    setExpandedIds((prev) => {
      const next = new Set(prev);
      next.add(eventId);
      return next;
    });
    onSelectEventLine(lineNumber);
    window.requestAnimationFrame(() => {
      nodeRefs.current.get(eventId)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
  };

  const toggleExpand = (eventId: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(eventId)) next.delete(eventId);
      else next.add(eventId);
      return next;
    });
  };

  const expandAllVisible = () => {
    setExpandedIds(new Set(visibleNodes.map((n) => n.id)));
  };

  const collapseAll = () => {
    setExpandedIds(new Set());
  };

  const selectedListIdx =
    selectedEventLine !== null
      ? rawTimelineEvents.findIndex((e) => e.lineNumber === selectedEventLine)
      : -1;

  const selectAdjacent = (offset: number) => {
    if (rawTimelineEvents.length === 0) return;
    const baseIdx = selectedListIdx >= 0 ? selectedListIdx : 0;
    const nextIdx = Math.max(0, Math.min(rawTimelineEvents.length - 1, baseIdx + offset));
    if (nextIdx >= visibleLimit) {
      setVisibleLimit(nextIdx + 40);
    }
    const targetLine = rawTimelineEvents[nextIdx].lineNumber;
    onSelectEventLine(targetLine);
    rowRefs.current.get(targetLine)?.focus();
  };

  const handleRowKeyDown = (e: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      const nextIdx = Math.min(rawTimelineEvents.length - 1, idx + 1);
      if (nextIdx >= visibleLimit) setVisibleLimit(nextIdx + 40);
      const next = rawTimelineEvents[nextIdx];
      if (next) {
        onSelectEventLine(next.lineNumber);
        rowRefs.current.get(next.lineNumber)?.focus();
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      const prev = rawTimelineEvents[Math.max(0, idx - 1)];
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

  const eventCountLabel =
    viewMode === 'reconstructed'
      ? `${filteredNodes.length.toLocaleString()} group${filteredNodes.length === 1 ? '' : 's'}`
      : `${rawTimelineEvents.length.toLocaleString()} line${rawTimelineEvents.length === 1 ? '' : 's'}`;

  const filterTabs: Array<{ id: TimelineFilter; label: string }> = [
    { id: 'KEY', label: 'Key events' },
    { id: 'HIGHLIGHTS', label: 'Highlights' },
    { id: 'ALL', label: 'All' },
    { id: 'CRITICAL', label: 'Critical' },
    { id: 'ERROR', label: 'Error' },
    { id: 'WARNING', label: 'Warning' },
    ...(timeline.timestampStats.missingCount > 0
      ? [{ id: 'UNTIMED' as TimelineFilter, label: `Untimed (${timeline.timestampStats.missingCount})` }]
      : []),
  ];

  return (
    <div className="space-y-5">
      <PageHeader
        title="Incidents"
        description={`Reconstructed incident timeline and raw log context for ${investigation.fileName}.`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <StatusToggle value={investigation.status} onChange={onUpdateStatus} />
            <TimelineExportMenu
              investigationId={investigation.id}
              fileName={investigation.fileName}
              timeline={timeline}
              onNotify={onNotify}
            />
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

      {/* Reconstruction Overview Milestones */}
      <TimelineInsightsStrip
        timeline={timeline}
        onJumpToEvent={jumpToEvent}
        timestampMode={settings.timestampFormat}
      />

      {/* Potential Cascading Failures */}
      <TimelineCascadesCard
        cascades={timeline.cascades}
        onJumpToEvent={jumpToEvent}
      />

      {/* Data Quality & Correlation Gaps */}
      <TimelineQualityGapsCard
        gaps={timeline.dataQualityGaps}
        onSelectLine={(ln) => {
          const host = timeline.events.find((n) => n.lineNumbers.includes(ln));
          if (host) jumpToEvent(host.id, ln);
          else onSelectEventLine(ln);
        }}
      />

      {/* Main Split: Interactive Chronological Timeline + Docked Context Panel */}
      <div className="flex flex-col lg:flex-row gap-4 items-start">
        <section
          aria-label="Incident timeline"
          className="w-full min-w-0 flex-1 rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] overflow-hidden"
        >
          {/* Header, Time-Bucket Strip & Filters */}
          <div className="border-b border-[#e3e7ed] dark:border-[#1e2430] px-4 py-3.5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Clock className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
                <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
                  Chronological timeline
                </h3>
                <span className="font-mono text-xs tabular-nums text-neutral-500 dark:text-[#8693ab]">
                  {eventCountLabel}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {activeBucket && (
                  <button
                    type="button"
                    onClick={() => setActiveBucket(null)}
                    className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    Clear window ({activeBucket.bucketLabel})
                  </button>
                )}

                {viewMode === 'reconstructed' && visibleNodes.length > 0 && (
                  <div className="flex items-center gap-1.5 text-[11px] text-neutral-500 dark:text-[#8693ab]">
                    <button
                      type="button"
                      onClick={expandAllVisible}
                      className="hover:text-neutral-900 dark:hover:text-white hover:underline"
                    >
                      Expand all
                    </button>
                    <span aria-hidden="true">·</span>
                    <button
                      type="button"
                      onClick={collapseAll}
                      className="hover:text-neutral-900 dark:hover:text-white hover:underline"
                    >
                      Collapse
                    </button>
                  </div>
                )}

                <div
                  role="group"
                  aria-label="Timeline view mode"
                  className="flex items-center gap-0.5 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f1f3f6] dark:bg-[#0a0c10] p-0.5"
                >
                  <button
                    type="button"
                    aria-pressed={viewMode === 'reconstructed'}
                    onClick={() => setViewMode('reconstructed')}
                    className={`rounded px-2 py-1 text-[11px] font-medium transition-colors whitespace-nowrap ${
                      viewMode === 'reconstructed'
                        ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                        : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-white'
                    }`}
                  >
                    Reconstructed
                  </button>
                  <button
                    type="button"
                    aria-pressed={viewMode === 'raw'}
                    onClick={() => setViewMode('raw')}
                    className={`rounded px-2 py-1 text-[11px] font-medium transition-colors whitespace-nowrap ${
                      viewMode === 'raw'
                        ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                        : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-white'
                    }`}
                  >
                    Raw lines
                  </button>
                </div>
              </div>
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
                {filterTabs.map((tab) => (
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

          {/* Reconstructed Grouped Timeline */}
          {viewMode === 'reconstructed' ? (
            <div className="max-h-[680px] overflow-y-auto divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
              {visibleNodes.length === 0 ? (
                <div className="px-6 py-12 text-center space-y-2">
                  <p className="text-sm font-medium text-neutral-900 dark:text-white">
                    No reconstructed events match these filters
                  </p>
                  <p className="text-xs text-neutral-500 dark:text-[#8693ab]">
                    Adjust severity, service, time window, or search query to inspect events.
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
                  {visibleNodes.map((node, idx) => {
                    const sev = SEVERITY_META[node.level];
                    const isExpanded = expandedIds.has(node.id);
                    const isSelected =
                      selectedEventLine !== null && node.lineNumbers.includes(selectedEventLine);
                    const incomingRels = relationsByEvent.incoming.get(node.id) ?? [];
                    const outgoingRels = relationsByEvent.outgoing.get(node.id) ?? [];
                    const isImportant =
                      node.highlights.includes('critical-onset') ||
                      node.highlights.includes('earliest-failure') ||
                      node.highlights.includes('earliest-warning');
                    const showUntimedDivider =
                      node.hasMissingTimestamp &&
                      (idx === 0 || !visibleNodes[idx - 1].hasMissingTimestamp);

                    const gapLabel =
                      !node.hasMissingTimestamp &&
                      node.deltaFromPrevMs !== null &&
                      node.deltaFromPrevMs >= 1000
                        ? `+${formatDurationMs(node.deltaFromPrevMs)}`
                        : null;

                    return (
                      <div
                        key={node.id}
                        ref={(el) => {
                          if (el) nodeRefs.current.set(node.id, el);
                          else nodeRefs.current.delete(node.id);
                        }}
                        className={isSelected ? 'bg-blue-500/5' : ''}
                      >
                        {showUntimedDivider && (
                          <div className="border-y border-amber-500/30 bg-amber-500/10 px-4 py-2 text-[11px] font-medium text-amber-800 dark:text-amber-200">
                            Events without timestamps (kept in original file line order — times are not fabricated)
                          </div>
                        )}

                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          onClick={() => {
                            toggleExpand(node.id);
                            onSelectEventLine(node.firstLineNumber);
                          }}
                          className={`flex w-full items-start gap-3 px-4 py-3 text-left transition-colors focus-visible:outline-offset-[-2px] ${
                            isImportant
                              ? 'hover:bg-[#f6f8fc] dark:hover:bg-[#141925]'
                              : 'hover:bg-[#f9fafb] dark:hover:bg-[#141821]'
                          }`}
                        >
                          {/* Timestamp column */}
                          <div className="w-[78px] shrink-0 pt-0.5 font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#8693ab]">
                            {node.hasMissingTimestamp ? (
                              <span className="text-[10px] font-semibold text-amber-600 dark:text-amber-400">
                                NO TIME
                              </span>
                            ) : (
                              <div>{formatTime(node.timestampUtc, settings.timestampFormat)}</div>
                            )}
                            {gapLabel && (
                              <div className="text-[10px] text-neutral-400 dark:text-[#5d687d]">
                                {gapLabel}
                              </div>
                            )}
                          </div>

                          {/* Rail node */}
                          <div className="flex flex-col items-center pt-1.5 shrink-0 self-stretch" aria-hidden="true">
                            <span
                              className={`h-2.5 w-2.5 rounded-full ${sev.barClass} ${
                                isImportant || isSelected
                                  ? 'ring-2 ring-blue-500/70 ring-offset-2 ring-offset-white dark:ring-offset-[#10131a]'
                                  : ''
                              }`}
                            />
                            {idx < visibleNodes.length - 1 && (
                              <span className="mt-1.5 w-px flex-1 min-h-[16px] bg-[#dfe4ec] dark:bg-[#232936]" />
                            )}
                          </div>

                          {/* Event content */}
                          <div className="min-w-0 flex-1 space-y-1.5">
                            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                              <span className={`font-semibold ${sev.textClass}`}>{node.level}</span>
                              <span className="text-neutral-400 dark:text-neutral-600">·</span>
                              <span className="font-medium text-neutral-800 dark:text-[#d5dce8]">
                                {node.service}
                              </span>
                              {node.entryCount > 1 && (
                                <span className="rounded border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f1f3f6] dark:bg-[#191f2a] px-1.5 py-0 text-[10px] font-medium tabular-nums text-neutral-700 dark:text-[#c7d0e0]">
                                  ×{node.entryCount}
                                </span>
                              )}
                              {node.traceIds.slice(0, 1).map((tid) => (
                                <span
                                  key={tid}
                                  className="truncate max-w-[140px] rounded border border-[#e3e7ed] dark:border-[#262e3d] px-1.5 text-[10px] text-neutral-500 dark:text-[#8693ab]"
                                >
                                  trace:{tid}
                                </span>
                              ))}
                              {node.errorCodes.slice(0, 1).map((code) => (
                                <span
                                  key={code}
                                  className="rounded border border-blue-500/30 bg-blue-500/8 px-1.5 text-[10px] text-blue-700 dark:text-blue-300"
                                >
                                  {code}
                                </span>
                              ))}
                            </div>

                            <p className="font-mono text-xs leading-relaxed text-neutral-900 dark:text-[#e6eaf2] break-words">
                              {node.title}
                            </p>

                            {(node.highlights.length > 0 || incomingRels.length > 0 || outgoingRels.length > 0) && (
                              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                                {node.highlights.slice(0, 4).map((h) => {
                                  const meta = HIGHLIGHT_LABELS[h];
                                  return (
                                    <span
                                      key={h}
                                      className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${meta.className}`}
                                    >
                                      {meta.label}
                                    </span>
                                  );
                                })}
                                {incomingRels.slice(0, 1).map((rel) => {
                                  const tier = EVIDENCE_TIER_META[rel.evidenceTier];
                                  return (
                                    <span
                                      key={rel.id}
                                      title={rel.rationale}
                                      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-mono ${tier.className}`}
                                    >
                                      <Link2 className="h-2.5 w-2.5" />
                                      from L{rel.sourceLineNumber} · {tier.label}
                                    </span>
                                  );
                                })}
                              </div>
                            )}
                          </div>

                          <div className="flex items-center gap-2 pt-0.5 shrink-0">
                            <span className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#7a869e] whitespace-nowrap">
                              {node.entryCount > 1
                                ? `L${node.firstLineNumber}–${node.lastLineNumber}`
                                : `L${node.firstLineNumber}`}
                            </span>
                            {isExpanded ? (
                              <ChevronDown className="h-3.5 w-3.5 text-neutral-400" />
                            ) : (
                              <ChevronRight className="h-3.5 w-3.5 text-neutral-400" />
                            )}
                          </div>
                        </button>

                        {/* Expanded inline original log lines & evidence relationships */}
                        {isExpanded && (
                          <div className="border-t border-[#e3e7ed] dark:border-[#1e2430] bg-[#f7f8fa] dark:bg-[#0b0e14] px-4 py-3 space-y-3 sm:pl-[96px]">
                            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-neutral-600 dark:text-[#94a0b8]">
                              <span className="leading-relaxed">
                                {node.importanceReason ? `${node.importanceReason} ` : ''}
                                {node.summary}
                              </span>
                              <span className="font-mono text-[10px] tabular-nums text-neutral-500 dark:text-[#7a869e]">
                                Importance {node.importanceScore}/100
                              </span>
                            </div>

                            {/* Evidence-backed relationships */}
                            {(incomingRels.length > 0 || outgoingRels.length > 0) && (
                              <div className="rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-2.5 space-y-1.5">
                                <div className="flex items-center gap-1.5 text-[11px] font-medium text-neutral-700 dark:text-[#c7d0e0]">
                                  <GitBranch className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
                                  Relationships
                                </div>
                                {[...incomingRels, ...outgoingRels].slice(0, 4).map((rel) => {
                                  const isIncoming = rel.targetEventId === node.id;
                                  const targetId = isIncoming ? rel.sourceEventId : rel.targetEventId;
                                  const targetLine = isIncoming
                                    ? rel.sourceLineNumber
                                    : rel.targetLineNumber;
                                  const tier = EVIDENCE_TIER_META[rel.evidenceTier];
                                  return (
                                    <div
                                      key={rel.id}
                                      className="flex flex-wrap items-start justify-between gap-2 text-[11px]"
                                    >
                                      <div className="min-w-0 flex-1 space-y-0.5">
                                        <div className="flex flex-wrap items-center gap-1.5">
                                          <span className="text-neutral-500 dark:text-[#8693ab]">
                                            {isIncoming ? 'Follows' : 'Precedes'}
                                          </span>
                                          <button
                                            type="button"
                                            onClick={() => jumpToEvent(targetId, targetLine)}
                                            className="font-mono text-blue-600 dark:text-blue-400 hover:underline"
                                          >
                                            L{targetLine}
                                          </button>
                                          <span
                                            className={`rounded border px-1.5 py-0 text-[10px] font-mono ${tier.className}`}
                                          >
                                            {tier.label}
                                          </span>
                                        </div>
                                        <p className="text-neutral-500 dark:text-[#7a869e]">
                                          {rel.rationale}
                                        </p>
                                      </div>
                                    </div>
                                  );
                                })}
                              </div>
                            )}

                            {/* Original log entries verbatim */}
                            <div className="space-y-1.5">
                              <p className="text-[11px] font-medium text-neutral-700 dark:text-[#c7d0e0]">
                                Original log entr{node.originalEntries.length === 1 ? 'y' : 'ies'} ({node.originalEntries.length})
                              </p>
                              <div className="max-h-72 overflow-y-auto rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#080a0f] divide-y divide-[#e3e7ed] dark:divide-[#1a1f2a]">
                                {node.originalEntries.map((orig) => (
                                  <div key={orig.lineNumber} className="p-2.5 space-y-1.5">
                                    <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] text-neutral-500 dark:text-[#7a869e]">
                                      <div className="flex flex-wrap items-center gap-2">
                                        <span className="font-semibold text-neutral-700 dark:text-[#c7d0e0]">
                                          L{orig.lineNumber}
                                        </span>
                                        <span>{orig.timestamp ?? 'no timestamp'}</span>
                                        {orig.sourceFormat && <span>{orig.sourceFormat}</span>}
                                      </div>
                                      <div className="flex items-center gap-2">
                                        <button
                                          type="button"
                                          onClick={() => onSelectEventLine(orig.lineNumber)}
                                          className="text-blue-600 dark:text-blue-400 hover:underline"
                                        >
                                          Inspect context
                                        </button>
                                        <button
                                          type="button"
                                          onClick={() => onAskAiAboutEvent(orig)}
                                          className="inline-flex items-center gap-1 text-neutral-600 dark:text-[#94a0b8] hover:text-blue-600 dark:hover:text-blue-400"
                                        >
                                          <Bot className="h-3 w-3" />
                                          Ask AI
                                        </button>
                                      </div>
                                    </div>
                                    <pre className="whitespace-pre-wrap break-all font-mono text-[11px] leading-relaxed text-neutral-900 dark:text-[#e6eaf2]">
                                      {orig.raw}
                                    </pre>
                                    {orig.stackTrace && (
                                      <pre className="whitespace-pre-wrap break-all rounded border border-red-500/20 bg-red-500/5 p-2 font-mono text-[10px] leading-relaxed text-red-700 dark:text-red-300">
                                        {orig.stackTrace}
                                      </pre>
                                    )}
                                  </div>
                                ))}
                              </div>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}

                  {filteredNodes.length > visibleLimit && (
                    <div className="flex items-center justify-between gap-3 bg-[#f9fafb] dark:bg-[#0d1016] px-4 py-3 text-xs text-neutral-500 dark:text-[#8693ab]">
                      <span className="font-mono tabular-nums">
                        Showing {visibleNodes.length} of {filteredNodes.length.toLocaleString()} event groups
                      </span>
                      <button
                        type="button"
                        onClick={() => setVisibleLimit((l) => l + 100)}
                        className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-3 py-1 text-xs font-medium text-neutral-800 dark:text-neutral-200 hover:border-blue-500"
                      >
                        Load 100 more
                      </button>
                    </div>
                  )}
                </>
              )}
            </div>
          ) : (
            /* Flat Raw Lines Stream */
            <div className="max-h-[600px] overflow-y-auto divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
              {visibleRawEvents.length === 0 ? (
                <div className="px-6 py-12 text-center space-y-2">
                  <p className="text-sm font-medium text-neutral-900 dark:text-white">
                    No events match these filters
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
                  {visibleRawEvents.map((ev, idx) => {
                    const isSelected = selectedEventLine === ev.lineNumber;
                    const isFirstFailure = summary.firstFailure?.lineNumber === ev.lineNumber;
                    const sev = SEVERITY_META[ev.level];
                    const prev = idx > 0 ? visibleRawEvents[idx - 1] : null;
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

                  {rawTimelineEvents.length > visibleLimit && (
                    <div className="flex items-center justify-between gap-3 bg-[#f9fafb] dark:bg-[#0d1016] px-4 py-3 text-xs text-neutral-500 dark:text-[#8693ab]">
                      <span className="font-mono tabular-nums">
                        Showing {visibleRawEvents.length} of {rawTimelineEvents.length.toLocaleString()} events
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
          )}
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
              hasNext={selectedListIdx >= 0 && selectedListIdx < rawTimelineEvents.length - 1}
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
                hasNext={selectedListIdx >= 0 && selectedListIdx < rawTimelineEvents.length - 1}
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
