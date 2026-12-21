import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import { ChevronDown, ChevronLeft, ChevronRight, Layers, List, Search } from 'lucide-react';
import type {
  InvestigationRecord,
  LogLevel,
  ParsedLogEntry,
  WorkspaceSettings,
} from '../types/logsense';

interface LogExplorerViewProps {
  investigation: InvestigationRecord | null;
  highlightedLine: number | null;
  initialLevelFilter: 'ALL' | LogLevel;
  settings: WorkspaceSettings;
  onClearHighlight: () => void;
  onNavigateUpload: () => void;
}

const SEVERITY_TEXT_COLORS: Record<LogLevel, string> = {
  FATAL: 'text-rose-600 dark:text-rose-400',
  CRITICAL: 'text-red-600 dark:text-red-400',
  ERROR: 'text-orange-600 dark:text-orange-400',
  WARNING: 'text-amber-600 dark:text-amber-400',
  INFO: 'text-emerald-600 dark:text-emerald-400',
  DEBUG: 'text-sky-600 dark:text-sky-400',
  UNKNOWN: 'text-slate-500 dark:text-slate-400',
};

const LEVEL_TABS: Array<'ALL' | LogLevel> = [
  'ALL',
  'FATAL',
  'CRITICAL',
  'ERROR',
  'WARNING',
  'INFO',
  'DEBUG',
];

const ERROR_KEYWORDS_REGEX =
  /\b(FATAL|CRITICAL|ERROR|EXCEPTION|TIMEOUT|TIMED OUT|ECONNREFUSED|ECONNRESET|ENOTFOUND|EHOSTUNREACH|OOMKILLER|OUT OF MEMORY|401|403|500|502|503|504|CRASHLOOPBACKOFF|DEADLOCK|UNHANDLED|TYPEERROR|FAILED)\b/gi;

function HighlightedMessage({
  text,
  searchQuery,
}: {
  text: string;
  searchQuery: string;
}) {
  const q = searchQuery.trim();
  const pattern = q
    ? new RegExp(
        `(${q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}|${ERROR_KEYWORDS_REGEX.source})`,
        'gi'
      )
    : ERROR_KEYWORDS_REGEX;

  const parts = text.split(pattern);
  return (
    <>
      {parts.map((part, idx) => {
        if (!part) return null;
        if (q && part.toLowerCase() === q.toLowerCase()) {
          return (
            <mark
              key={idx}
              className="rounded-xs bg-blue-500/25 px-0.5 text-blue-900 dark:text-blue-100"
            >
              {part}
            </mark>
          );
        }
        if (new RegExp(`^(${ERROR_KEYWORDS_REGEX.source})$`, 'i').test(part)) {
          return (
            <span
              key={idx}
              className="rounded-xs bg-red-500/15 px-0.5 font-semibold text-orange-700 dark:text-orange-300"
            >
              {part}
            </span>
          );
        }
        return <Fragment key={idx}>{part}</Fragment>;
      })}
    </>
  );
}

function formatTs(ts: string | null, mode: 'utc' | 'local'): string {
  if (!ts) return '—';
  const ms = Date.parse(ts);
  if (Number.isNaN(ms)) return ts;
  if (mode === 'local') {
    return new Date(ms).toLocaleString();
  }
  return ts.replace('T', ' ').replace('Z', '');
}

export function LogExplorerView({
  investigation,
  highlightedLine,
  initialLevelFilter,
  settings,
  onClearHighlight,
  onNavigateUpload,
}: LogExplorerViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [levelFilter, setLevelFilter] = useState<'ALL' | LogLevel>(initialLevelFilter);
  const [serviceFilter, setServiceFilter] = useState<string>('ALL');
  const [fromTime, setFromTime] = useState('');
  const [toTime, setToTime] = useState('');
  const [viewMode, setViewMode] = useState<'flat' | 'grouped'>('flat');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(settings.explorerPageSize);
  const [expandedLines, setExpandedLines] = useState<Set<number>>(new Set());
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(new Set());
  const rowRefs = useRef<Map<number, HTMLTableRowElement>>(new Map());

  useEffect(() => {
    setPageSize(settings.explorerPageSize);
  }, [settings.explorerPageSize]);

  useEffect(() => {
    setLevelFilter(initialLevelFilter);
  }, [initialLevelFilter]);

  const services = useMemo(() => {
    if (!investigation) return [];
    return investigation.summary.services.map((s) => s.name);
  }, [investigation]);

  const entryIndexMap = useMemo(() => {
    const map = new Map<number, number>();
    if (!investigation) return map;
    investigation.logEntries.forEach((e, idx) => map.set(e.lineNumber, idx));
    return map;
  }, [investigation]);

  const filteredEntries = useMemo(() => {
    if (!investigation) return [];
    const q = searchQuery.trim().toLowerCase();
    const fromMs = fromTime ? Date.parse(fromTime) : NaN;
    const toMs = toTime ? Date.parse(toTime) : NaN;

    return investigation.logEntries.filter((entry) => {
      if (levelFilter !== 'ALL') {
        if (levelFilter === 'CRITICAL') {
          if (entry.level !== 'CRITICAL' && entry.level !== 'FATAL') return false;
        } else if (entry.level !== levelFilter) {
          return false;
        }
      }
      if (serviceFilter !== 'ALL' && entry.service !== serviceFilter) return false;
      if (!Number.isNaN(fromMs) && entry.timestampMs !== null && entry.timestampMs < fromMs) {
        return false;
      }
      if (!Number.isNaN(toMs) && entry.timestampMs !== null && entry.timestampMs > toMs) {
        return false;
      }
      if (q) {
        const hay =
          `${entry.lineNumber} ${entry.service} ${entry.level} ${entry.message} ${entry.raw}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [investigation, levelFilter, serviceFilter, fromTime, toTime, searchQuery]);

  useEffect(() => {
    setPage(1);
  }, [levelFilter, serviceFilter, fromTime, toTime, searchQuery, pageSize]);

  useEffect(() => {
    if (highlightedLine !== null && investigation) {
      setViewMode('flat');
      setLevelFilter('ALL');
      setServiceFilter('ALL');
      setFromTime('');
      setToTime('');
      setSearchQuery('');

      const idx = investigation.logEntries.findIndex(
        (e) => e.lineNumber === highlightedLine
      );
      if (idx >= 0) {
        const targetPage = Math.floor(idx / pageSize) + 1;
        setPage(targetPage);
        setExpandedLines((prev) => new Set(prev).add(highlightedLine));
      }

      const timer = setTimeout(() => {
        const el = rowRefs.current.get(highlightedLine);
        el?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }, 90);
      return () => clearTimeout(timer);
    }
  }, [highlightedLine, investigation, pageSize]);

  const groupedEntries = useMemo(() => {
    const map = new Map<
      string,
      { template: string; level: LogLevel; entries: ParsedLogEntry[] }
    >();
    for (const entry of filteredEntries) {
      const key = `${entry.level}::${entry.normalizedMessage || entry.message}`;
      const existing = map.get(key);
      if (!existing) {
        map.set(key, {
          template: entry.normalizedMessage || entry.message,
          level: entry.level,
          entries: [entry],
        });
      } else {
        existing.entries.push(entry);
      }
    }
    return Array.from(map.entries())
      .map(([key, val]) => ({ key, ...val }))
      .sort((a, b) => b.entries.length - a.entries.length);
  }, [filteredEntries]);

  if (!investigation) {
    return (
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-10 text-center space-y-3">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">
          No Log File Loaded
        </h2>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Upload a log file or load a sample incident to inspect parsed entries and surrounding context.
        </p>
        <button
          type="button"
          onClick={onNavigateUpload}
          className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500"
        >
          New Investigation
        </button>
      </div>
    );
  }

  const totalPages = Math.max(1, Math.ceil(filteredEntries.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedEntries = filteredEntries.slice(
    (safePage - 1) * pageSize,
    safePage * pageSize
  );

  const toggleExpand = (lineNumber: number) => {
    setExpandedLines((prev) => {
      const next = new Set(prev);
      if (next.has(lineNumber)) next.delete(lineNumber);
      else next.add(lineNumber);
      return next;
    });
  };

  const toggleGroup = (key: string) => {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const getSurroundingContext = (lineNumber: number): ParsedLogEntry[] => {
    const idx = entryIndexMap.get(lineNumber);
    if (idx === undefined) return [];
    const start = Math.max(0, idx - 3);
    const end = Math.min(investigation.logEntries.length, idx + 4);
    return investigation.logEntries.slice(start, end);
  };

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-4 space-y-3 shadow-xs dark:shadow-none">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="relative flex-1 min-w-[240px]">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                if (highlightedLine !== null) onClearHighlight();
              }}
              placeholder="Search messages, keywords, trace IDs, or line numbers..."
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] py-2 pl-9 pr-3 font-mono text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={serviceFilter}
              onChange={(e) => setServiceFilter(e.target.value)}
              aria-label="Filter by service"
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] px-3 py-2 text-xs text-slate-800 dark:text-slate-200 focus:border-blue-500 focus:outline-none"
            >
              <option value="ALL">All Services ({services.length})</option>
              {services.map((svc) => (
                <option key={svc} value={svc}>
                  {svc}
                </option>
              ))}
            </select>

            <div className="flex items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-[#090d16] p-1">
              <button
                type="button"
                onClick={() => setViewMode('flat')}
                className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  viewMode === 'flat'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <List className="h-3.5 w-3.5" />
                Stream
              </button>
              <button
                type="button"
                onClick={() => setViewMode('grouped')}
                className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  viewMode === 'grouped'
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <Layers className="h-3.5 w-3.5" />
                Grouped ({groupedEntries.length})
              </button>
            </div>
          </div>
        </div>

        {/* Severity & Timestamp Filters */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-[#090d16] p-1">
            {LEVEL_TABS.map((lvl) => (
              <button
                key={lvl}
                type="button"
                onClick={() => setLevelFilter(lvl)}
                className={`rounded-md px-2.5 py-1 font-mono text-[11px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                  levelFilter === lvl
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {lvl}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <label className="text-slate-600 dark:text-slate-400" htmlFor="ts-from">
              From
            </label>
            <input
              id="ts-from"
              type="text"
              value={fromTime}
              onChange={(e) => setFromTime(e.target.value)}
              placeholder="2026-12-21T08:40:00Z"
              className="w-40 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] px-2.5 py-1 font-mono text-[11px] text-slate-800 dark:text-slate-200 placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
            />
            <label className="text-slate-600 dark:text-slate-400" htmlFor="ts-to">
              To
            </label>
            <input
              id="ts-to"
              type="text"
              value={toTime}
              onChange={(e) => setToTime(e.target.value)}
              placeholder="2026-12-21T09:00:00Z"
              className="w-40 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] px-2.5 py-1 font-mono text-[11px] text-slate-800 dark:text-slate-200 placeholder:text-slate-400 dark:placeholder:text-slate-600 focus:border-blue-500 focus:outline-none"
            />
            {(fromTime ||
              toTime ||
              levelFilter !== 'ALL' ||
              serviceFilter !== 'ALL' ||
              searchQuery) && (
              <button
                type="button"
                onClick={() => {
                  setFromTime('');
                  setToTime('');
                  setLevelFilter('ALL');
                  setServiceFilter('ALL');
                  setSearchQuery('');
                  onClearHighlight();
                }}
                className="text-xs text-blue-600 dark:text-blue-400 hover:underline"
              >
                Reset
              </button>
            )}
          </div>
        </div>

        {highlightedLine !== null && (
          <div className="flex items-center justify-between rounded-lg border border-blue-500/30 bg-blue-50 dark:bg-blue-500/10 px-3 py-1.5 text-xs text-blue-700 dark:text-blue-200">
            <span className="font-mono">Jumped to cited log entry at Line {highlightedLine}</span>
            <button
              type="button"
              onClick={onClearHighlight}
              className="text-blue-600 dark:text-blue-300 hover:underline"
            >
              Clear highlight
            </button>
          </div>
        )}
      </div>

      {viewMode === 'grouped' ? (
        <div className="space-y-2.5">
          {groupedEntries.length === 0 ? (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b111d] p-8 text-center text-xs text-slate-600 dark:text-slate-400">
              No log entries match the active filters.
            </div>
          ) : (
            groupedEntries.map((group) => {
              const isOpen = expandedGroups.has(group.key);
              return (
                <div
                  key={group.key}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] overflow-hidden"
                >
                  <button
                    type="button"
                    onClick={() => toggleGroup(group.key)}
                    className="flex w-full items-center justify-between gap-4 px-4 py-3 text-left transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/30"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex items-center gap-2 font-mono text-xs">
                        <span className={`font-semibold ${SEVERITY_TEXT_COLORS[group.level]}`}>
                          {group.level}
                        </span>
                        <span className="text-slate-400 dark:text-slate-600">·</span>
                        <span className="tabular-nums text-slate-700 dark:text-slate-200">
                          {group.entries.length} occurrence(s)
                        </span>
                      </div>
                      <p className="truncate font-mono text-xs text-slate-700 dark:text-slate-300">
                        {group.template}
                      </p>
                    </div>
                    {isOpen ? (
                      <ChevronDown className="h-4 w-4 text-slate-400 shrink-0" />
                    ) : (
                      <ChevronRight className="h-4 w-4 text-slate-400 shrink-0" />
                    )}
                  </button>
                  {isOpen && (
                    <div className="border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] divide-y divide-slate-200 dark:divide-slate-800/60">
                      {group.entries.slice(0, 20).map((entry) => (
                        <div
                          key={entry.lineNumber}
                          className="flex items-start justify-between gap-4 px-4 py-2 font-mono text-xs"
                        >
                          <div className="min-w-0 flex-1">
                            <span className="mr-3 tabular-nums text-slate-500">
                              L{entry.lineNumber}
                            </span>
                            <span className="mr-3 text-slate-500 dark:text-slate-400">
                              {formatTs(entry.timestamp, settings.timestampFormat)}
                            </span>
                            <span className="text-slate-800 dark:text-slate-200 break-words">
                              <HighlightedMessage
                                text={entry.message}
                                searchQuery={searchQuery}
                              />
                            </span>
                          </div>
                          <button
                            type="button"
                            onClick={() => {
                              setViewMode('flat');
                              toggleExpand(entry.lineNumber);
                              const idx = filteredEntries.findIndex(
                                (e) => e.lineNumber === entry.lineNumber
                              );
                              if (idx >= 0) setPage(Math.floor(idx / pageSize) + 1);
                            }}
                            className="text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
                          >
                            View context
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      ) : (
        <div className="overflow-hidden rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b111d] shadow-xs dark:shadow-none">
          <div className="max-h-[600px] overflow-auto">
            <table className="w-full border-collapse text-left font-mono text-xs">
              <thead className="sticky top-0 z-10 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0f1624] text-slate-600 dark:text-slate-400">
                <tr>
                  <th className="w-16 px-3 py-2.5 font-medium">Line</th>
                  <th className="w-48 px-3 py-2.5 font-medium">Timestamp</th>
                  <th className="w-24 px-3 py-2.5 font-medium">Level</th>
                  <th className="w-36 px-3 py-2.5 font-medium">Service</th>
                  <th className="px-3 py-2.5 font-medium">Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/60">
                {pagedEntries.length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
                      className="px-4 py-10 text-center font-sans text-xs text-slate-600 dark:text-slate-400"
                    >
                      No log entries match the active filters.
                    </td>
                  </tr>
                ) : (
                  pagedEntries.map((entry: ParsedLogEntry) => {
                    const isHighlighted = highlightedLine === entry.lineNumber;
                    const isExpanded = expandedLines.has(entry.lineNumber);
                    const contextLines = isExpanded
                      ? getSurroundingContext(entry.lineNumber)
                      : [];

                    return (
                      <tr
                        key={entry.lineNumber}
                        ref={(el) => {
                          if (el) rowRefs.current.set(entry.lineNumber, el);
                          else rowRefs.current.delete(entry.lineNumber);
                        }}
                        className={`align-top transition-colors ${
                          isHighlighted
                            ? 'bg-blue-50 dark:bg-blue-500/15 ring-1 ring-inset ring-blue-500/50'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/35'
                        }`}
                      >
                        <td className="px-3 py-2 tabular-nums text-slate-500">
                          <button
                            type="button"
                            onClick={() => toggleExpand(entry.lineNumber)}
                            aria-label={`Expand log entry line ${entry.lineNumber}`}
                            className="inline-flex items-center gap-1 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                          >
                            {isExpanded ? (
                              <ChevronDown className="h-3.5 w-3.5" />
                            ) : (
                              <ChevronRight className="h-3.5 w-3.5" />
                            )}
                            <span>{entry.lineNumber}</span>
                          </button>
                        </td>
                        <td className="px-3 py-2 tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {formatTs(entry.timestamp, settings.timestampFormat)}
                        </td>
                        <td
                          className={`px-3 py-2 font-semibold whitespace-nowrap ${SEVERITY_TEXT_COLORS[entry.level]}`}
                        >
                          {entry.level}
                        </td>
                        <td className="px-3 py-2 text-slate-700 dark:text-slate-300 truncate max-w-[160px]">
                          {entry.service}
                        </td>
                        <td className="px-3 py-2 text-slate-900 dark:text-slate-200 break-words">
                          <button
                            type="button"
                            onClick={() => toggleExpand(entry.lineNumber)}
                            className="text-left w-full"
                          >
                            <HighlightedMessage
                              text={entry.message}
                              searchQuery={searchQuery}
                            />
                          </button>
                          {isExpanded && (
                            <div className="mt-2.5 space-y-2.5 border-t border-slate-200 dark:border-slate-800 pt-2.5 text-[11px] text-slate-600 dark:text-slate-400">
                              <div className="flex flex-wrap gap-4">
                                <span>
                                  Source: <strong className="text-slate-800 dark:text-slate-200">{entry.service}</strong>
                                </span>
                                {entry.traceId && (
                                  <span>
                                    Trace ID: <strong className="text-blue-600 dark:text-blue-300">{entry.traceId}</strong>
                                  </span>
                                )}
                              </div>

                              {settings.showNormalizedTemplates && (
                                <div>
                                  <span className="text-slate-500">Pattern Template: </span>
                                  <span className="text-purple-700 dark:text-purple-300">
                                    {entry.normalizedMessage}
                                  </span>
                                </div>
                              )}

                              <div>
                                <span className="text-slate-500">Original Log Entry:</span>
                                <pre className="mt-1 whitespace-pre-wrap rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#090d16] p-2.5 text-[11px] text-slate-800 dark:text-slate-300">
                                  {entry.raw}
                                </pre>
                              </div>

                              {contextLines.length > 1 && (
                                <div>
                                  <span className="text-slate-500">
                                    Surrounding Log Context (±3 lines):
                                  </span>
                                  <div className="mt-1 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#090d16] divide-y divide-slate-200 dark:divide-slate-800/70">
                                    {contextLines.map((ctx) => (
                                      <div
                                        key={ctx.lineNumber}
                                        className={`flex gap-3 px-2.5 py-1.5 ${
                                          ctx.lineNumber === entry.lineNumber
                                            ? 'bg-blue-50 dark:bg-blue-500/15 font-semibold text-slate-900 dark:text-white'
                                            : 'text-slate-600 dark:text-slate-400'
                                        }`}
                                      >
                                        <span className="w-10 shrink-0 tabular-nums text-slate-500">
                                          L{ctx.lineNumber}
                                        </span>
                                        <span
                                          className={`w-16 shrink-0 ${SEVERITY_TEXT_COLORS[ctx.level]}`}
                                        >
                                          {ctx.level}
                                        </span>
                                        <span className="truncate">{ctx.message}</span>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0f1624] px-4 py-2.5 text-xs text-slate-600 dark:text-slate-400">
            <div className="font-mono tabular-nums">
              Showing{' '}
              {filteredEntries.length === 0 ? 0 : (safePage - 1) * pageSize + 1}–
              {Math.min(safePage * pageSize, filteredEntries.length)} of{' '}
              {filteredEntries.length.toLocaleString()} entries
            </div>

            <div className="flex items-center gap-3">
              <select
                value={pageSize}
                onChange={(e) => setPageSize(Number(e.target.value))}
                aria-label="Rows per page"
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0b111d] px-2 py-1 font-mono text-xs text-slate-800 dark:text-slate-200"
              >
                {[25, 50, 100, 250].map((size) => (
                  <option key={size} value={size}>
                    {size} / page
                  </option>
                ))}
              </select>

              <div className="flex items-center gap-1">
                <button
                  type="button"
                  disabled={safePage <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  aria-label="Previous page"
                  className="rounded-md border border-slate-300 dark:border-slate-700 p-1 text-slate-700 dark:text-slate-300 hover:border-slate-400 disabled:opacity-40"
                >
                  <ChevronLeft className="h-4 w-4" />
                </button>
                <span className="px-2 font-mono tabular-nums text-slate-800 dark:text-slate-200">
                  {safePage} / {totalPages}
                </span>
                <button
                  type="button"
                  disabled={safePage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  aria-label="Next page"
                  className="rounded-md border border-slate-300 dark:border-slate-700 p-1 text-slate-700 dark:text-slate-300 hover:border-slate-400 disabled:opacity-40"
                >
                  <ChevronRight className="h-4 w-4" />
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
