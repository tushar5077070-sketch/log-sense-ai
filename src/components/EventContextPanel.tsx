import {
  ArrowUpRight,
  ChevronDown,
  ChevronUp,
  MessageSquare,
  X,
} from 'lucide-react';
import type {
  CorrelationChain,
  ParsedLogEntry,
  WorkspaceSettings,
} from '../types/logsense';
import { CopyButton } from './ui/CopyButton';
import { SEVERITY_META } from './ui/DesignSystem';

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
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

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
  onNotify,
}: EventContextPanelProps) {
  const entryIndex = allEntries.findIndex((e) => e.lineNumber === entry.lineNumber);
  const start = entryIndex >= 0 ? Math.max(0, entryIndex - 5) : 0;
  const end = entryIndex >= 0 ? Math.min(allEntries.length, entryIndex + 6) : 0;
  const contextLines = entryIndex >= 0 ? allEntries.slice(start, end) : [];

  const matchingChain = correlationChains.find(
    (c) =>
      c.failureLine === entry.lineNumber ||
      c.precedingEvents.some((p) => p.lineNumber === entry.lineNumber)
  );

  return (
    <div className="flex h-full flex-col bg-white dark:bg-[#10131a] text-neutral-900 dark:text-[#e6eaf2]">
      <div className="flex items-start justify-between gap-3 border-b border-[#e3e7ed] dark:border-[#1e2430] px-4 py-3.5">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
            <span className={`font-semibold ${SEVERITY_META[entry.level].textClass}`}>
              {entry.level}
            </span>
            <span className="text-neutral-400 dark:text-neutral-600" aria-hidden="true">
              ·
            </span>
            <span className="tabular-nums text-neutral-800 dark:text-white">
              {entry.endLineNumber && entry.endLineNumber > entry.lineNumber
                ? `Lines ${entry.lineNumber}–${entry.endLineNumber}`
                : `Line ${entry.lineNumber}`}
            </span>
            <span className="text-neutral-400 dark:text-neutral-600" aria-hidden="true">
              ·
            </span>
            <span className="truncate text-neutral-600 dark:text-[#94a0b8]">
              {entry.service}
            </span>
            {entry.sourceFormat && (
              <>
                <span className="text-neutral-400 dark:text-neutral-600" aria-hidden="true">
                  ·
                </span>
                <span className="text-neutral-500 dark:text-[#7a869e]">
                  {entry.sourceFormat}
                </span>
              </>
            )}
          </div>
          <p className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#7a869e]">
            {formatTimestamp(entry.timestamp, settings.timestampFormat)}
            {entry.traceId ? ` · trace ${entry.traceId}` : ''}
            {entry.errorCode ? ` · ${entry.errorCode}` : ''}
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
                className="rounded-md p-1.5 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white disabled:opacity-35"
              >
                <ChevronUp className="h-4 w-4" />
              </button>
              <button
                type="button"
                disabled={!hasNext}
                onClick={onNext}
                aria-label="Next event"
                title="Next event"
                className="rounded-md p-1.5 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white disabled:opacity-35"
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
            className="rounded-md p-1.5 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto px-4 py-4 space-y-5">
        <div className="space-y-3">
          <p className="font-mono text-xs leading-relaxed text-neutral-900 dark:text-[#e6eaf2] break-words">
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
              className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-neutral-200 transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
            >
              Open in Explorer
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        <section className="space-y-2 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-xs font-semibold text-neutral-800 dark:text-white">
              Original log entry
            </h3>
            <div className="flex items-center gap-1.5">
              <CopyButton
                text={entry.message}
                label="Message"
                title="Copy parsed error message"
                successMessage={`Copied message from line ${entry.lineNumber}`}
                onNotify={onNotify}
              />
              <CopyButton
                text={entry.raw}
                label="Copy raw"
                title="Copy raw log line"
                successMessage={`Copied raw log line ${entry.lineNumber}`}
                onNotify={onNotify}
              />
            </div>
          </div>
          <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0a0c10] p-3 font-mono text-[11px] leading-relaxed text-neutral-800 dark:text-[#e6eaf2]">
            {entry.raw}
          </pre>
        </section>

        {entry.stackTrace && (
          <section className="space-y-2 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-4">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-neutral-800 dark:text-white">
                Stack trace
              </h3>
              <CopyButton
                text={entry.stackTrace}
                label="Copy trace"
                successMessage="Stack trace copied"
                onNotify={onNotify}
              />
            </div>
            <pre className="max-h-52 overflow-auto whitespace-pre-wrap break-words rounded-md border border-red-500/25 bg-[#f9fafb] dark:bg-[#0a0c10] p-3 font-mono text-[11px] leading-relaxed text-neutral-800 dark:text-[#e6eaf2]">
              {entry.stackTrace}
            </pre>
          </section>
        )}

        {(entry.parseWarning || entry.levelSource === 'inferred' || entry.serviceSource === 'missing') && (
          <section className="space-y-1.5 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-4 text-xs">
            <h3 className="font-semibold text-neutral-800 dark:text-white">
              Extraction notes
            </h3>
            {entry.parseWarning && (
              <p className="text-amber-700 dark:text-amber-300 font-mono text-[11px]">
                {entry.parseWarning}
              </p>
            )}
            <p className="text-[11px] text-neutral-500 dark:text-[#8693ab]">
              Severity: {entry.levelSource ?? 'explicit'} · Service:{' '}
              {entry.serviceSource === 'missing' ? 'not present in source log' : (entry.serviceSource ?? 'explicit')}
            </p>
          </section>
        )}

        {entry.metadata && Object.keys(entry.metadata).length > 0 && (
          <section className="space-y-2 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-4">
            <h3 className="text-xs font-semibold text-neutral-800 dark:text-white">
              Structured fields
            </h3>
            <dl className="grid grid-cols-2 gap-2 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0a0c10] p-3 font-mono text-[11px]">
              {Object.entries(entry.metadata).map(([k, v]) => (
                <div key={k} className="min-w-0">
                  <dt className="truncate text-neutral-500 dark:text-[#7a869e]">{k}</dt>
                  <dd className="truncate text-neutral-900 dark:text-[#e6eaf2]">{String(v)}</dd>
                </div>
              ))}
            </dl>
          </section>
        )}

        {settings.showNormalizedTemplates && entry.normalizedMessage && (
          <section className="space-y-1.5 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-4">
            <h3 className="text-xs font-semibold text-neutral-800 dark:text-white">
              Normalized pattern
            </h3>
            <p className="rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0a0c10] px-3 py-2 font-mono text-[11px] text-neutral-700 dark:text-[#b4bfd3] break-words">
              {entry.normalizedMessage}
            </p>
          </section>
        )}

        {matchingChain && (
          <section className="space-y-1.5 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-4">
            <h3 className="text-xs font-semibold text-neutral-800 dark:text-white">
              Related sequence
            </h3>
            <p className="text-xs leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
              {matchingChain.summary}
            </p>
            <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11px] text-neutral-500 dark:text-[#8693ab]">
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

        {contextLines.length > 0 && (
          <section className="space-y-2 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-4">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-neutral-800 dark:text-white">
                Surrounding context
              </h3>
              <span className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#7a869e]">
                ±5 lines
              </span>
            </div>

            <div className="overflow-hidden rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0a0c10] divide-y divide-[#e3e7ed] dark:divide-[#1a1f29]">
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
                        : 'text-neutral-600 dark:text-[#94a0b8] hover:bg-neutral-100 dark:hover:bg-[#141821] hover:text-neutral-900 dark:hover:text-white'
                    }`}
                  >
                    <span
                      className={`w-10 shrink-0 tabular-nums ${
                        isActive
                          ? 'font-semibold text-blue-600 dark:text-blue-400'
                          : 'text-neutral-400 dark:text-[#66728a]'
                      }`}
                    >
                      L{ctx.lineNumber}
                    </span>
                    <span className={`w-16 shrink-0 font-medium ${SEVERITY_META[ctx.level].textClass}`}>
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
