import { useEffect, useState } from 'react';
import {
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  MessageSquare,
  X,
} from 'lucide-react';
import type {
  CorrelationChain,
  LogLevel,
  ParsedLogEntry,
  WorkspaceSettings,
} from '../types/logsense';

interface EventContextPanelProps {
  entry: ParsedLogEntry;
  allEntries: ParsedLogEntry[];
  correlationChains: CorrelationChain[];
  settings: WorkspaceSettings;
  onSelectLine: (lineNumber: number) => void;
  onClose: () => void;
  onOpenInExplorer: (lineNumber: number) => void;
  onAskAiAboutEvent: (entry: ParsedLogEntry) => void;
  hasPrev?: boolean;
  hasNext?: boolean;
  onPrev?: () => void;
  onNext?: () => void;
}

const LEVEL_STYLES: Record<LogLevel, string> = {
  FATAL: 'text-rose-600 dark:text-rose-400',
  CRITICAL: 'text-red-600 dark:text-red-400',
  ERROR: 'text-orange-600 dark:text-orange-400',
  WARNING: 'text-amber-600 dark:text-amber-400',
  INFO: 'text-emerald-600 dark:text-emerald-400',
  DEBUG: 'text-sky-600 dark:text-sky-400',
  UNKNOWN: 'text-neutral-500 dark:text-neutral-400',
};

function formatTimestamp(ts: string | null, format: 'utc' | 'local'): string {
  if (!ts) return 'No timestamp';
  const ms = Date.parse(ts);
  if (Number.isNaN(ms)) return ts;
  if (format === 'local') return new Date(ms).toLocaleString();
  return ts.replace('T', ' ').replace('Z', ' UTC');
}

export function EventContextPanel({
  entry,
  allEntries,
  correlationChains,
  settings,
  onSelectLine,
  onClose,
  onOpenInExplorer,
  onAskAiAboutEvent,
  hasPrev = false,
  hasNext = false,
  onPrev,
  onNext,
}: EventContextPanelProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    setCopied(false);
  }, [entry.lineNumber]);

  const entryIndex = allEntries.findIndex((e) => e.lineNumber === entry.lineNumber);
  const start = entryIndex >= 0 ? Math.max(0, entryIndex - 5) : 0;
  const end = entryIndex >= 0 ? Math.min(allEntries.length, entryIndex + 6) : 0;
  const contextLines = entryIndex >= 0 ? allEntries.slice(start, end) : [];

  const matchingChain = correlationChains.find(
    (c) =>
      c.failureLine === entry.lineNumber ||
      c.precedingEvents.some((p) => p.lineNumber === entry.lineNumber)
  );

  const handleCopyRaw = async () => {
    try {
      await navigator.clipboard.writeText(entry.raw);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API unavailable in restricted contexts
    }
  };

  return (
    <div className="flex h-full flex-col bg-white dark:bg-[#161920] text-neutral-900 dark:text-neutral-100">
      {/* Panel Header */}
      <div className="flex items-start justify-between gap-3 border-b border-neutral-200 dark:border-[#262b36] px-4 py-3.5">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
            <span className={`font-semibold ${LEVEL_STYLES[entry.level]}`}>
              {entry.level}
            </span>
            <span className="text-neutral-400 dark:text-neutral-600" aria-hidden="true">
              ·
            </span>
            <span className="tabular-nums text-neutral-700 dark:text-neutral-200">
              Line {entry.lineNumber}
            </span>
            <span className="text-neutral-400 dark:text-neutral-600" aria-hidden="true">
              ·
            </span>
            <span className="truncate text-neutral-600 dark:text-neutral-400">
              {entry.service}
            </span>
          </div>
          <p className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-neutral-400">
            {formatTimestamp(entry.timestamp, settings.timestampFormat)}
            {entry.traceId ? ` · trace ${entry.traceId}` : ''}
          </p>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          {(onPrev || onNext) && (
            <>
              <button
                type="button"
                disabled={!hasPrev}
                onClick={onPrev}
                aria-label="Previous event"
                title="Previous event"
                className="rounded-md p-1.5 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-[#222732] hover:text-neutral-900 dark:hover:text-white disabled:opacity-35"
              >
                <ChevronUp className="h-4 w-4" />
              </button>
              <button
                type="button"
                disabled={!hasNext}
                onClick={onNext}
                aria-label="Next event"
                title="Next event"
                className="rounded-md p-1.5 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-[#222732] hover:text-neutral-900 dark:hover:text-white disabled:opacity-35"
              >
                <ChevronDown className="h-4 w-4" />
              </button>
            </>
          )}
          <button
            type="button"
            onClick={onClose}
            aria-label="Close event context panel"
            title="Close (Esc)"
            className="rounded-md p-1.5 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-[#222732] hover:text-neutral-900 dark:hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Scrollable Body */}
      <div className="flex-1 overflow-y-auto px-4 py-4 space-y-5">
        {/* Primary Message & Quick Actions */}
        <div className="space-y-3">
          <p className="font-mono text-xs leading-relaxed text-neutral-900 dark:text-neutral-100 break-words">
            {entry.message}
          </p>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onAskAiAboutEvent(entry)}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
            >
              <MessageSquare className="h-3.5 w-3.5" />
              Ask AI about this
            </button>
            <button
              type="button"
              onClick={() => onOpenInExplorer(entry.lineNumber)}
              className="inline-flex items-center gap-1.5 rounded-md border border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#1b1f27] px-3 py-1.5 text-xs font-medium text-neutral-700 dark:text-neutral-200 transition-colors hover:border-blue-500 hover:text-neutral-900 dark:hover:text-white whitespace-nowrap shrink-0"
            >
              Open in Explorer
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Original Raw Log Line(s) & Stack Trace */}
        <section className="space-y-2 border-t border-neutral-200 dark:border-[#262b36] pt-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-xs font-semibold text-neutral-800 dark:text-neutral-200">
              Original log entry
            </h3>
            <button
              type="button"
              onClick={handleCopyRaw}
              className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium text-neutral-600 dark:text-neutral-400 hover:bg-neutral-100 dark:hover:bg-[#222732] hover:text-neutral-900 dark:hover:text-white"
            >
              {copied ? (
                <>
                  <Check className="h-3 w-3 text-emerald-500" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" />
                  Copy raw
                </>
              )}
            </button>
          </div>
          <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded-lg border border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#0f1115] p-3 font-mono text-[11px] leading-relaxed text-neutral-800 dark:text-neutral-200">
            {entry.raw}
          </pre>
        </section>

        {/* Normalized Pattern Template */}
        {settings.showNormalizedTemplates && entry.normalizedMessage && (
          <section className="space-y-1.5 border-t border-neutral-200 dark:border-[#262b36] pt-4">
            <h3 className="text-xs font-semibold text-neutral-800 dark:text-neutral-200">
              Normalized pattern
            </h3>
            <p className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#0f1115] px-3 py-2 font-mono text-[11px] text-neutral-700 dark:text-neutral-300 break-words">
              {entry.normalizedMessage}
            </p>
          </section>
        )}

        {/* Correlation Note */}
        {matchingChain && (
          <section className="space-y-1.5 border-t border-neutral-200 dark:border-[#262b36] pt-4">
            <h3 className="text-xs font-semibold text-neutral-800 dark:text-neutral-200">
              Related sequence
            </h3>
            <p className="text-xs leading-relaxed text-neutral-600 dark:text-neutral-400">
              {matchingChain.summary}
            </p>
            <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11px] text-neutral-500 dark:text-neutral-400">
              <span>Services: {matchingChain.relatedServices.join(', ')}</span>
              <span>·</span>
              <button
                type="button"
                onClick={() => onSelectLine(matchingChain.failureLine)}
                className="text-blue-600 dark:text-blue-400 hover:underline"
              >
                Anchor L{matchingChain.failureLine}
              </button>
            </div>
          </section>
        )}

        {/* Surrounding Context (±5 lines) */}
        {contextLines.length > 0 && (
          <section className="space-y-2 border-t border-neutral-200 dark:border-[#262b36] pt-4">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-neutral-800 dark:text-neutral-200">
                Surrounding context
              </h3>
              <span className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-neutral-400">
                ±5 lines
              </span>
            </div>

            <div className="overflow-hidden rounded-lg border border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#0f1115] divide-y divide-neutral-200 dark:divide-[#1f242f]">
              {contextLines.map((ctx) => {
                const isActive = ctx.lineNumber === entry.lineNumber;
                return (
                  <button
                    key={ctx.lineNumber}
                    type="button"
                    onClick={() => onSelectLine(ctx.lineNumber)}
                    aria-current={isActive ? 'true' : undefined}
                    className={`flex w-full items-start gap-2.5 px-3 py-2 text-left font-mono text-[11px] transition-colors ${
                      isActive
                        ? 'bg-blue-500/12 text-neutral-900 dark:text-white'
                        : 'text-neutral-600 dark:text-neutral-400 hover:bg-neutral-100 dark:hover:bg-[#1b1f27] hover:text-neutral-900 dark:hover:text-neutral-200'
                    }`}
                  >
                    <span
                      className={`w-10 shrink-0 tabular-nums ${
                        isActive
                          ? 'font-semibold text-blue-600 dark:text-blue-400'
                          : 'text-neutral-400 dark:text-neutral-500'
                      }`}
                    >
                      L{ctx.lineNumber}
                    </span>
                    <span className={`w-16 shrink-0 font-medium ${LEVEL_STYLES[ctx.level]}`}>
                      {ctx.level}
                    </span>
                    <span className="min-w-0 flex-1 break-words leading-relaxed">
                      {ctx.message}
                    </span>
                  </button>
                );
              })}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
