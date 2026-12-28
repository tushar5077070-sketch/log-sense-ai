import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  GitBranch,
  Info,
  Link2,
} from 'lucide-react';
import {
  formatDurationMs,
  formatTimelineAsMarkdown,
} from '../lib/timelineReconstructor';
import { copyTextToClipboard } from '../lib/clipboard';
import type {
  ReconstructedTimeline,
  TimelineCascadeChain,
  TimelineEvidenceTier,
  TimelineHighlightKind,
} from '../types/logsense';
import { SEVERITY_META } from './ui/DesignSystem';

export const HIGHLIGHT_LABELS: Record<
  TimelineHighlightKind,
  { label: string; className: string }
> = {
  'earliest-warning': {
    label: 'Earliest warning',
    className:
      'border-amber-500/40 bg-amber-500/12 text-amber-700 dark:text-amber-300',
  },
  'earliest-failure': {
    label: 'Earliest failure',
    className:
      'border-orange-500/45 bg-orange-500/12 text-orange-700 dark:text-orange-300',
  },
  'critical-onset': {
    label: 'Critical onset',
    className:
      'border-red-500/45 bg-red-500/12 text-red-700 dark:text-red-300',
  },
  'cascade-origin': {
    label: 'Cascade origin',
    className:
      'border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300',
  },
  'cascade-impact': {
    label: 'Cascade impact',
    className:
      'border-red-500/35 bg-red-500/10 text-red-700 dark:text-red-300',
  },
  'anomaly-spike': {
    label: 'Anomaly spike',
    className:
      'border-orange-500/40 bg-orange-500/10 text-orange-700 dark:text-orange-300',
  },
  'stack-trace': {
    label: 'Stack trace',
    className:
      'border-neutral-300 dark:border-[#343d4f] bg-neutral-100 dark:bg-[#191f2a] text-neutral-700 dark:text-[#c7d0e0]',
  },
  'recovery-signal': {
    label: 'Recovery',
    className:
      'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
  },
  'out-of-order': {
    label: 'Out of order',
    className:
      'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300',
  },
  'missing-timestamp': {
    label: 'Missing timestamp',
    className:
      'border-amber-500/45 bg-amber-500/12 text-amber-800 dark:text-amber-200',
  },
};

export const EVIDENCE_TIER_META: Record<
  TimelineEvidenceTier,
  { label: string; className: string; isStrong: boolean }
> = {
  'shared-trace': {
    label: 'Shared trace ID',
    className:
      'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
    isStrong: true,
  },
  'shared-error-code': {
    label: 'Shared error code',
    className:
      'border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300',
    isStrong: true,
  },
  'same-service-sequence': {
    label: 'Same service',
    className:
      'border-neutral-300 dark:border-[#343d4f] bg-neutral-100 dark:bg-[#191f2a] text-neutral-700 dark:text-[#c7d0e0]',
    isStrong: false,
  },
  'temporal-proximity': {
    label: 'Temporal only (hypothesis)',
    className:
      'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300',
    isStrong: false,
  },
};

export function TimelineExportMenu({
  investigationId,
  fileName,
  timeline,
  onNotify,
}: {
  investigationId: string;
  fileName: string;
  timeline: ReconstructedTimeline;
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onOutside);
    window.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onOutside);
      window.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const triggerDownload = (format: 'json' | 'csv' | 'md') => {
    const url = `/api/investigations/${encodeURIComponent(investigationId)}/timeline?format=${format}`;
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `LogSense_Timeline_${fileName.replace(/[^A-Za-z0-9_.-]/g, '_')}.${format}`;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    setOpen(false);
    onNotify?.('success', `Timeline exported as ${format.toUpperCase()}`, fileName);
  };

  const handleCopyMarkdown = async () => {
    const ok = await copyTextToClipboard(formatTimelineAsMarkdown(timeline, fileName));
    if (ok) {
      setCopied(true);
      onNotify?.('success', 'Timeline copied as Markdown');
      window.setTimeout(() => setCopied(false), 1800);
    } else {
      onNotify?.('error', 'Could not copy timeline to clipboard');
    }
    setOpen(false);
  };

  return (
    <div ref={containerRef} className="relative shrink-0">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-haspopup="menu"
        aria-expanded={open}
        className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-neutral-200 transition-colors hover:border-blue-500 whitespace-nowrap"
      >
        <Download className="h-3.5 w-3.5" />
        Export timeline
        <ChevronDown className="h-3.5 w-3.5 text-neutral-400" />
      </button>

      {open && (
        <div
          role="menu"
          className="absolute right-0 z-30 mt-1.5 w-48 rounded-lg border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#141821] p-1 shadow-xl"
        >
          <button
            type="button"
            role="menuitem"
            onClick={() => triggerDownload('json')}
            className="flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left text-xs text-neutral-800 dark:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-[#1e2430]"
          >
            <span>Download JSON</span>
            <span className="font-mono text-[10px] text-neutral-400">.json</span>
          </button>
          <button
            type="button"
            role="menuitem"
            onClick={() => triggerDownload('csv')}
            className="flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left text-xs text-neutral-800 dark:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-[#1e2430]"
          >
            <span>Download CSV</span>
            <span className="font-mono text-[10px] text-neutral-400">.csv</span>
          </button>
          <button
            type="button"
            role="menuitem"
            onClick={() => triggerDownload('md')}
            className="flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left text-xs text-neutral-800 dark:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-[#1e2430]"
          >
            <span>Download Markdown</span>
            <span className="font-mono text-[10px] text-neutral-400">.md</span>
          </button>
          <div className="my-1 border-t border-[#e3e7ed] dark:border-[#232936]" />
          <button
            type="button"
            role="menuitem"
            onClick={handleCopyMarkdown}
            className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-left text-xs text-neutral-800 dark:text-neutral-200 hover:bg-neutral-100 dark:hover:bg-[#1e2430]"
          >
            {copied ? (
              <Check className="h-3.5 w-3.5 text-emerald-500" />
            ) : (
              <Copy className="h-3.5 w-3.5 text-neutral-400" />
            )}
            <span>Copy as Markdown</span>
          </button>
        </div>
      )}
    </div>
  );
}

export function TimelineInsightsStrip({
  timeline,
  onJumpToEvent,
  timestampMode,
}: {
  timeline: ReconstructedTimeline;
  onJumpToEvent: (eventId: string, lineNumber: number) => void;
  timestampMode: 'utc' | 'local';
}) {
  const { timestampStats: stats, earliestWarning, earliestFailure, peakCritical } = timeline;

  const fmtTime = (utc: string | null) => {
    if (!utc) return 'no timestamp';
    const ms = Date.parse(utc);
    if (Number.isNaN(ms)) return utc;
    return timestampMode === 'local'
      ? new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
      : `${utc.slice(11, 19)} UTC`;
  };

  return (
    <section
      aria-label="Timeline reconstruction milestones"
      className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-neutral-600 dark:text-[#94a0b8]">
          <span className="font-display font-semibold text-neutral-900 dark:text-white">
            Timeline reconstruction
          </span>
          <span className="font-mono tabular-nums">
            {stats.coveragePercent}% timestamped ({stats.normalizedCount.toLocaleString()}/{stats.totalEntries.toLocaleString()})
          </span>
          <span aria-hidden="true">·</span>
          <span className="font-mono tabular-nums">Span: {stats.spanLabel}</span>
          <span aria-hidden="true">·</span>
          <span className="font-mono tabular-nums">
            {timeline.totalEventCount} event group{timeline.totalEventCount === 1 ? '' : 's'}
          </span>
          {stats.outOfOrderCount > 0 && (
            <>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums text-amber-600 dark:text-amber-400">
                {stats.outOfOrderCount} re-ordered
              </span>
            </>
          )}
        </div>

        <span className="inline-flex items-center gap-1.5 text-[11px] text-neutral-500 dark:text-[#7a869e]">
          <Info className="h-3.5 w-3.5 shrink-0" />
          Chronological order alone does not prove causation
        </span>
      </div>

      <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
        <button
          type="button"
          disabled={!earliestWarning}
          onClick={() => earliestWarning && onJumpToEvent(earliestWarning.eventId, earliestWarning.lineNumber)}
          className="rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0d1016] px-3 py-2.5 text-left transition-colors hover:border-amber-500/60 disabled:opacity-60 disabled:hover:border-[#e3e7ed] dark:disabled:hover:border-[#232936]"
        >
          <div className="flex items-center justify-between gap-2 text-[11px]">
            <span className="font-medium text-amber-600 dark:text-amber-400">Earliest warning</span>
            <span className="font-mono tabular-nums text-neutral-500 dark:text-[#7a869e]">
              {earliestWarning ? `L${earliestWarning.lineNumber} · ${fmtTime(earliestWarning.timestampUtc)}` : 'None'}
            </span>
          </div>
          <p className="mt-1 truncate font-mono text-xs text-neutral-800 dark:text-[#d5dce8]">
            {earliestWarning ? `${earliestWarning.service}: ${earliestWarning.message}` : 'No WARNING entries found'}
          </p>
        </button>

        <button
          type="button"
          disabled={!earliestFailure}
          onClick={() => earliestFailure && onJumpToEvent(earliestFailure.eventId, earliestFailure.lineNumber)}
          className="rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0d1016] px-3 py-2.5 text-left transition-colors hover:border-orange-500/60 disabled:opacity-60 disabled:hover:border-[#e3e7ed] dark:disabled:hover:border-[#232936]"
        >
          <div className="flex items-center justify-between gap-2 text-[11px]">
            <span className="font-medium text-orange-600 dark:text-orange-400">Earliest failure</span>
            <span className="font-mono tabular-nums text-neutral-500 dark:text-[#7a869e]">
              {earliestFailure ? `L${earliestFailure.lineNumber} · ${fmtTime(earliestFailure.timestampUtc)}` : 'None'}
            </span>
          </div>
          <p className="mt-1 truncate font-mono text-xs text-neutral-800 dark:text-[#d5dce8]">
            {earliestFailure ? `${earliestFailure.service}: ${earliestFailure.message}` : 'No ERROR/CRITICAL/FATAL entries'}
          </p>
        </button>

        <button
          type="button"
          disabled={!peakCritical}
          onClick={() => peakCritical && onJumpToEvent(peakCritical.eventId, peakCritical.lineNumber)}
          className="rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0d1016] px-3 py-2.5 text-left transition-colors hover:border-red-500/60 disabled:opacity-60 disabled:hover:border-[#e3e7ed] dark:disabled:hover:border-[#232936]"
        >
          <div className="flex items-center justify-between gap-2 text-[11px]">
            <span className="font-medium text-red-600 dark:text-red-400">First critical / fatal</span>
            <span className="font-mono tabular-nums text-neutral-500 dark:text-[#7a869e]">
              {peakCritical ? `L${peakCritical.lineNumber} · ${fmtTime(peakCritical.timestampUtc)}` : 'None'}
            </span>
          </div>
          <p className="mt-1 truncate font-mono text-xs text-neutral-800 dark:text-[#d5dce8]">
            {peakCritical ? `${peakCritical.service}: ${peakCritical.message}` : 'No CRITICAL/FATAL entries'}
          </p>
        </button>
      </div>
    </section>
  );
}

export function TimelineCascadesCard({
  cascades,
  onJumpToEvent,
}: {
  cascades: TimelineCascadeChain[];
  onJumpToEvent: (eventId: string, lineNumber: number) => void;
}) {
  const [open, setOpen] = useState(true);
  if (cascades.length === 0) return null;

  const strengthStyle: Record<TimelineCascadeChain['evidenceStrength'], { label: string; cls: string }> = {
    strong: {
      label: 'Evidence-linked',
      cls: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
    },
    moderate: {
      label: 'Mixed evidence',
      cls: 'border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300',
    },
    hypothesis: {
      label: 'Hypothesis (timing only)',
      cls: 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300',
    },
  };

  return (
    <section className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] overflow-hidden">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left border-b border-[#e3e7ed] dark:border-[#1e2430] hover:bg-[#f9fafb] dark:hover:bg-[#141821]"
      >
        <div className="flex items-center gap-2 min-w-0">
          {open ? (
            <ChevronDown className="h-4 w-4 text-neutral-400 shrink-0" />
          ) : (
            <ChevronRight className="h-4 w-4 text-neutral-400 shrink-0" />
          )}
          <GitBranch className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
          <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
            Potential cascading failures
          </h3>
          <span className="font-mono text-xs tabular-nums text-neutral-500 dark:text-[#8693ab]">
            {cascades.length} sequence{cascades.length === 1 ? '' : 's'}
          </span>
        </div>
      </button>

      {open && (
        <div className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
          {cascades.map((chain) => {
            const st = strengthStyle[chain.evidenceStrength];
            return (
              <div key={chain.id} className="px-4 py-3.5 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-display text-xs font-semibold text-neutral-900 dark:text-white">
                      {chain.title}
                    </span>
                    <span className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${st.cls}`}>
                      {st.label}
                    </span>
                  </div>
                  {chain.totalSpanMs !== null && (
                    <span className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#8693ab]">
                      Total span: {formatDurationMs(chain.totalSpanMs)}
                    </span>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  {chain.steps.map((step, idx) => {
                    const sev = SEVERITY_META[step.level];
                    const linkMeta =
                      step.linkEvidence !== 'origin'
                        ? EVIDENCE_TIER_META[step.linkEvidence]
                        : null;
                    return (
                      <div key={step.eventId} className="flex items-center gap-1.5">
                        {idx > 0 && (
                          <div className="flex items-center gap-1 text-[10px] text-neutral-400 dark:text-[#6f7b92]">
                            <ArrowRight className="h-3 w-3 shrink-0" />
                            {step.deltaMsFromPrev !== null && (
                              <span className="font-mono tabular-nums">
                                +{formatDurationMs(step.deltaMsFromPrev)}
                              </span>
                            )}
                            {linkMeta && (
                              <span className="hidden sm:inline font-mono text-[10px] opacity-80">
                                ({linkMeta.isStrong ? 'linked' : 'timing'})
                              </span>
                            )}
                          </div>
                        )}
                        <button
                          type="button"
                          onClick={() => onJumpToEvent(step.eventId, step.lineNumber)}
                          title={step.summary}
                          className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2a3140] bg-[#f9fafb] dark:bg-[#0d1016] px-2 py-1 text-left transition-colors hover:border-blue-500"
                        >
                          <span className={`h-2 w-2 rounded-full ${sev.barClass}`} />
                          <span className="font-mono text-[11px] font-medium text-neutral-900 dark:text-white">
                            {step.service}
                          </span>
                          <span className={`font-mono text-[10px] font-semibold ${sev.textClass}`}>
                            {step.level}
                          </span>
                          <span className="font-mono text-[10px] tabular-nums text-neutral-500 dark:text-[#7a869e]">
                            L{step.lineNumber}
                          </span>
                        </button>
                      </div>
                    );
                  })}
                </div>

                <p className="text-xs text-neutral-600 dark:text-[#94a0b8]">
                  {chain.explanation}
                </p>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

export function TimelineQualityGapsCard({
  gaps,
  onSelectLine,
}: {
  gaps: ReconstructedTimeline['dataQualityGaps'];
  onSelectLine: (lineNumber: number) => void;
}) {
  const [open, setOpen] = useState(false);
  if (gaps.length === 0) return null;

  const hasHigh = gaps.some((g) => g.severity === 'high');

  return (
    <section
      className={`rounded-lg border overflow-hidden ${
        hasHigh
          ? 'border-amber-500/40 bg-amber-500/6'
          : 'border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a]'
      }`}
    >
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left"
      >
        <div className="flex items-center gap-2 min-w-0">
          <AlertTriangle
            className={`h-3.5 w-3.5 shrink-0 ${
              hasHigh ? 'text-amber-600 dark:text-amber-400' : 'text-neutral-500 dark:text-[#8693ab]'
            }`}
          />
          <span className="text-xs font-medium text-neutral-900 dark:text-neutral-100">
            {gaps.length} data quality &amp; correlation limitation{gaps.length === 1 ? '' : 's'}
          </span>
          <span className="hidden sm:inline text-xs text-neutral-500 dark:text-[#8693ab] truncate">
            — {gaps[0].title}
          </span>
        </div>
        {open ? (
          <ChevronDown className="h-3.5 w-3.5 text-neutral-400 shrink-0" />
        ) : (
          <ChevronRight className="h-3.5 w-3.5 text-neutral-400 shrink-0" />
        )}
      </button>

      {open && (
        <div className="border-t border-[#e3e7ed] dark:border-[#1e2430] divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
          {gaps.map((gap) => (
            <div key={gap.id} className="px-4 py-2.5 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`font-mono text-[10px] font-semibold uppercase ${
                    gap.severity === 'high'
                      ? 'text-red-600 dark:text-red-400'
                      : gap.severity === 'warning'
                        ? 'text-amber-600 dark:text-amber-400'
                        : 'text-blue-600 dark:text-blue-400'
                  }`}
                >
                  {gap.severity}
                </span>
                <span className="text-xs font-medium text-neutral-900 dark:text-white">
                  {gap.title}
                </span>
              </div>
              <p className="text-xs text-neutral-600 dark:text-[#94a0b8]">{gap.detail}</p>
              {gap.sampleLines.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                  <Link2 className="h-3 w-3 text-neutral-400" />
                  <span className="text-[11px] text-neutral-500 dark:text-[#7a869e]">Examples:</span>
                  {gap.sampleLines.map((ln) => (
                    <button
                      key={ln}
                      type="button"
                      onClick={() => onSelectLine(ln)}
                      className="rounded border border-[#cfd6e1] dark:border-[#2f3747] px-1.5 py-0.5 font-mono text-[10px] text-blue-600 dark:text-blue-400 hover:border-blue-500"
                    >
                      L{ln}
                    </button>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
