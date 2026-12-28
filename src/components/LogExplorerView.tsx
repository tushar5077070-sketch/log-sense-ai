import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Layers,
  List,
  MessageSquare,
  Search,
  X,
} from 'lucide-react';
import type {
  InvestigationRecord,
  LogLevel,
  ParsedLogEntry,
  WorkspaceSettings,
} from '../types/logsense';
import { CopyButton } from './ui/CopyButton';
import { EmptyState, PageHeader, SEVERITY_META } from './ui/DesignSystem';

interface LogExplorerViewProps {
  investigation: InvestigationRecord | null;
  highlightedLine: number | null;
  initialLevelFilter: 'ALL' | LogLevel;
  initialServiceFilter: string;
  initialViewMode?: 'flat' | 'grouped';
  settings: WorkspaceSettings;
  onClearHighlight: () => void;
  onNavigateUpload: () => void;
  onInspectLineInTimeline: (lineNumber: number) => void;
  onAskAiAboutEvent?: (entry: ParsedLogEntry) => void;
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

type SortField = 'lineNumber' | 'timestamp' | 'level' | 'service';

const ERROR_KEYWORDS_SOURCE =
  '\\b(FATAL|CRITICAL|ERROR|EXCEPTION|TIMEOUT|TIMED OUT|ECONNREFUSED|ECONNRESET|ENOTFOUND|EHOSTUNREACH|OOMKILLER|OUT OF MEMORY|401|403|500|502|503|504|CRASHLOOPBACKOFF|DEADLOCK|UNHANDLED|TYPEERROR|FAILED)\\b';
const ERROR_KEYWORDS_GLOBAL = new RegExp(ERROR_KEYWORDS_SOURCE, 'gi');
const ERROR_KEYWORDS_EXACT = new RegExp(`^(${ERROR_KEYWORDS_SOURCE})$`, 'i');

function HighlightedMessage({
  text,
  searchQuery,
  searchRegex,
}: {
  text: string;
  searchQuery: string;
  searchRegex: RegExp | null;
}) {
  const qLower = searchQuery.trim().toLowerCase();
  const pattern = searchRegex ?? ERROR_KEYWORDS_GLOBAL;
  const parts = text.split(pattern);

  return (
    <>
      {parts.map((part, idx) => {
        if (!part) return null;
        if (qLower && part.toLowerCase() === qLower) {
          return (
            <mark
              key={idx}
              className="rounded-xs bg-blue-500/25 px-0.5 text-blue-900 dark:text-blue-100"
            >
              {part}
            </mark>
          );
        }
        if (ERROR_KEYWORDS_EXACT.test(part)) {
          return (
            <span
              key={idx}
              className="rounded-xs bg-orange-500/15 px-0.5 font-semibold text-orange-700 dark:text-orange-300"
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
  if (mode === 'local') return new Date(ms).toLocaleString();
  return ts.replace('T', ' ').replace('Z', '');
}

export function LogExplorerView({
  investigation,
  highlightedLine,
  initialLevelFilter,
  initialServiceFilter,
  initialViewMode = 'flat',
  settings,
  onClearHighlight,
  onNavigateUpload,
  onInspectLineInTimeline,
  onAskAiAboutEvent,
  onNotify,
}: LogExplorerViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [levelFilter, setLevelFilter] = useState<'ALL' | LogLevel>(initialLevelFilter);
  const [serviceFilter, setServiceFilter] = useState<string>(initialServiceFilter);
  const [stackTraceOnly, setStackTraceOnly] = useState(false);
  const [fromTime, setFromTime] = useState('');
  const [toTime, setToTime] = useState('');
  const [sortBy, setSortBy] = useState<SortField>('lineNumber');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [viewMode, setViewMode] = useState<'flat' | 'grouped'>(initialViewMode);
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

  useEffect(() => {
    setServiceFilter(initialServiceFilter);
  }, [initialServiceFilter]);

  useEffect(() => {
    setViewMode(initialViewMode);
  }, [initialViewMode]);

  useEffect(() => {
    setExpandedLines(new Set());
    setExpandedGroups(new Set());
    setStackTraceOnly(false);
  }, [investigation?.id]);

  const searchRegex = useMemo(() => {
    const q = searchQuery.trim();
    if (!q) return null;
    const escaped = q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return new RegExp(`(${escaped}|${ERROR_KEYWORDS_SOURCE})`, 'gi');
  }, [searchQuery]);

  const levelTabs = useMemo<Array<'ALL' | LogLevel>>(() => {
    const base: Array<'ALL' | LogLevel> = [
      'ALL',
      'FATAL',
      'CRITICAL',
      'ERROR',
      'WARNING',
      'INFO',
      'DEBUG',
    ];
    if (investigation && investigation.summary.severityCounts.UNKNOWN > 0) {
      base.push('UNKNOWN');
    }
    return base;
  }, [investigation]);

  const services = useMemo(() => {
    if (!investigation) return [];
    return investigation.summary.services.map((s) => s.name);
  }, [investigation]);

  const stackTraceCount = useMemo(() => {
    if (!investigation) return 0;
    return investigation.logEntries.filter((e) => Boolean(e.stackTrace)).length;
  }, [investigation]);

  const entryIndexMap = useMemo(() => {
    const map = new Map<number, number>();
    if (!investigation) return map;
    investigation.logEntries.forEach((e, idx) => map.set(e.lineNumber, idx));
    return map;
  }, [investigation]);

  const fromMs = fromTime.trim() ? Date.parse(fromTime.trim()) : NaN;
  const toMs = toTime.trim() ? Date.parse(toTime.trim()) : NaN;
  const invalidFrom = Boolean(fromTime.trim() && Number.isNaN(fromMs));
  const invalidTo = Boolean(toTime.trim() && Number.isNaN(toMs));

  const filteredEntries = useMemo(() => {
    if (!investigation) return [];
    const q = searchQuery.trim().toLowerCase();
    const hasFrom = !Number.isNaN(fromMs);
    const hasTo = !Number.isNaN(toMs);

    const matched = investigation.logEntries.filter((entry) => {
      if (levelFilter !== 'ALL') {
        if (levelFilter === 'CRITICAL') {
          if (entry.level !== 'CRITICAL' && entry.level !== 'FATAL') return false;
        } else if (levelFilter === 'INFO') {
          if (entry.level !== 'INFO' && entry.level !== 'DEBUG') return false;
        } else if (entry.level !== levelFilter) {
          return false;
        }
      }
      if (serviceFilter !== 'ALL' && entry.service !== serviceFilter) return false;
      if (stackTraceOnly && !entry.stackTrace) return false;
      if (hasFrom && (entry.timestampMs === null || entry.timestampMs < fromMs)) return false;
      if (hasTo && (entry.timestampMs === null || entry.timestampMs > toMs)) return false;
      if (q) {
        const hay = `${entry.lineNumber} ${entry.service} ${entry.level} ${entry.message} ${entry.traceId ?? ''} ${entry.errorCode ?? ''} ${entry.sourceFormat ?? ''} ${entry.parseWarning ?? ''} ${entry.raw}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const sorted = [...matched].sort((a, b) => {
      let diff = 0;
      if (sortBy === 'lineNumber') {
        diff = a.lineNumber - b.lineNumber;
      } else if (sortBy === 'timestamp') {
        const ta = a.timestampMs ?? (sortDir === 'asc' ? Number.MAX_SAFE_INTEGER : Number.MIN_SAFE_INTEGER);
        const tb = b.timestampMs ?? (sortDir === 'asc' ? Number.MAX_SAFE_INTEGER : Number.MIN_SAFE_INTEGER);
        diff = ta - tb || a.lineNumber - b.lineNumber;
      } else if (sortBy === 'level') {
        diff =
          (SEVERITY_META[a.level]?.priority ?? 0) -
            (SEVERITY_META[b.level]?.priority ?? 0) || a.lineNumber - b.lineNumber;
      } else {
        diff = a.service.localeCompare(b.service) || a.lineNumber - b.lineNumber;
      }
      return sortDir === 'asc' ? diff : -diff;
    });

    return sorted;
  }, [
    investigation,
    levelFilter,
    serviceFilter,
    stackTraceOnly,
    fromMs,
    toMs,
    searchQuery,
    sortBy,
    sortDir,
  ]);

  const errorEntries = useMemo(
    () =>
      filteredEntries.filter(
        (e) => e.level === 'FATAL' || e.level === 'CRITICAL' || e.level === 'ERROR'
      ),
    [filteredEntries]
  );

  useEffect(() => {
    setPage(1);
  }, [levelFilter, serviceFilter, stackTraceOnly, fromTime, toTime, searchQuery, pageSize, sortBy, sortDir]);

  const scrollToLine = (lineNumber: number) => {
    setTimeout(() => {
      const el = rowRefs.current.get(lineNumber);
      el?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }, 80);
  };

  useEffect(() => {
    if (highlightedLine !== null && investigation) {
      setViewMode('flat');
      setLevelFilter('ALL');
      setServiceFilter('ALL');
      setStackTraceOnly(false);
      setFromTime('');
      setToTime('');
      setSearchQuery('');
      setSortBy('lineNumber');
      setSortDir('asc');

      const idx = investigation.logEntries.findIndex(
        (e) => e.lineNumber === highlightedLine
      );
      if (idx >= 0) {
        setPage(Math.floor(idx / pageSize) + 1);
        setExpandedLines((prev) => new Set(prev).add(highlightedLine));
      }
      scrollToLine(highlightedLine);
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
      <div className="space-y-5">
        <PageHeader
          title="Log Explorer"
          description="Search, filter, sort, group recurring patterns, and inspect raw stack traces across uploaded log files."
        />
        <EmptyState
          title="No log file loaded"
          description="Upload a .log, .txt, or .csv file—or run a sample scenario from Overview—to search, sort, and inspect individual log entries."
          actionLabel="Upload logs"
          onAction={onNavigateUpload}
        />
      </div>
    );
  }

  const totalPages = Math.max(1, Math.ceil(filteredEntries.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedEntries = filteredEntries.slice(
    (safePage - 1) * pageSize,
    safePage * pageSize
  );

  const hasActiveFilters = Boolean(
    fromTime ||
      toTime ||
      levelFilter !== 'ALL' ||
      serviceFilter !== 'ALL' ||
      stackTraceOnly ||
      searchQuery
  );

  const resetAllFilters = () => {
    setFromTime('');
    setToTime('');
    setLevelFilter('ALL');
    setServiceFilter('ALL');
    setStackTraceOnly(false);
    setSearchQuery('');
    setSortBy('lineNumber');
    setSortDir('asc');
    onClearHighlight();
    onNotify?.('info', 'Filters reset', 'Showing all log entries.');
  };

  const toggleSort = (field: SortField) => {
    if (sortBy === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(field);
      setSortDir(field === 'level' ? 'desc' : 'asc');
    }
  };

  const renderSortIcon = (field: SortField) => {
    if (sortBy !== field) {
      return <ArrowUpDown className="h-3 w-3 opacity-50" />;
    }
    return sortDir === 'asc' ? (
      <ArrowUp className="h-3 w-3 text-blue-600 dark:text-blue-400" />
    ) : (
      <ArrowDown className="h-3 w-3 text-blue-600 dark:text-blue-400" />
    );
  };

  const getAriaSort = (field: SortField): 'ascending' | 'descending' | 'none' => {
    if (sortBy !== field) return 'none';
    return sortDir === 'asc' ? 'ascending' : 'descending';
  };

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

  const allVisibleExpanded =
    viewMode === 'flat'
      ? pagedEntries.length > 0 && pagedEntries.every((e) => expandedLines.has(e.lineNumber))
      : groupedEntries.length > 0 && groupedEntries.every((g) => expandedGroups.has(g.key));

  const toggleExpandAll = () => {
    if (viewMode === 'flat') {
      if (allVisibleExpanded) {
        setExpandedLines((prev) => {
          const next = new Set(prev);
          pagedEntries.forEach((e) => next.delete(e.lineNumber));
          return next;
        });
      } else {
        setExpandedLines((prev) => {
          const next = new Set(prev);
          pagedEntries.forEach((e) => next.add(e.lineNumber));
          return next;
        });
      }
    } else {
      if (allVisibleExpanded) {
        setExpandedGroups(new Set());
      } else {
        setExpandedGroups(new Set(groupedEntries.map((g) => g.key)));
      }
    }
  };

  const getSurroundingContext = (lineNumber: number): ParsedLogEntry[] => {
    const idx = entryIndexMap.get(lineNumber);
    if (idx === undefined) return [];
    return investigation.logEntries.slice(
      Math.max(0, idx - 3),
      Math.min(investigation.logEntries.length, idx + 4)
    );
  };

  const formatVisibleErrors = () =>
    errorEntries
      .map((e) => e.raw)
      .join('\n\n');

  return (
    <div className="space-y-4">
      <PageHeader
        title="Log Explorer"
        description={`${filteredEntries.length.toLocaleString()} matching entries in ${investigation.fileName}${investigation.summary.formatDetection ? ` (${investigation.summary.formatDetection.label})` : ''}${levelFilter === 'INFO' ? ' (includes INFO & DEBUG)' : ''}${levelFilter === 'CRITICAL' ? ' (includes CRITICAL & FATAL)' : ''}. Press / to search.`}
        actions={
          <>
            {errorEntries.length > 0 && (
              <CopyButton
                text={formatVisibleErrors}
                label={`Copy errors (${errorEntries.length})`}
                copiedLabel="Errors copied"
                successMessage={`Copied ${errorEntries.length} error log entr${errorEntries.length === 1 ? 'y' : 'ies'}`}
                onNotify={onNotify}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
              />
            )}
            <button
              type="button"
              onClick={toggleExpandAll}
              disabled={
                viewMode === 'flat' ? pagedEntries.length === 0 : groupedEntries.length === 0
              }
              className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 disabled:opacity-45 whitespace-nowrap shrink-0"
            >
              {allVisibleExpanded ? 'Collapse all' : 'Expand all'}
            </button>
          </>
        }
      />

      {(investigation.summary.isTruncated ||
        investigation.summary.compactedFromCount ||
        investigation.summary.malformedLineCount > 0) && (
        <div
          role="status"
          className="rounded-md border border-amber-500/35 bg-amber-500/10 px-4 py-2 font-mono text-[11px] text-amber-800 dark:text-amber-200"
        >
          {investigation.summary.isTruncated && investigation.summary.truncatedLineCount
            ? `Line limit reached: ${investigation.summary.truncatedLineCount.toLocaleString()} trailing line(s) not parsed. `
            : ''}
          {investigation.summary.compactedFromCount && investigation.summary.storedEntryCount
            ? `Stored ${investigation.summary.storedEntryCount.toLocaleString()} of ${investigation.summary.compactedFromCount.toLocaleString()} entries (all failures prioritized). `
            : ''}
          {investigation.summary.malformedLineCount > 0
            ? `${investigation.summary.malformedLineCount} malformed/unstructured line(s) preserved verbatim with parse warnings.`
            : ''}
        </div>
      )}

      {/* Search, Filters & View Toggle */}
      <div className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="relative flex-1 min-w-[240px]">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-neutral-400" />
            <input
              type="text"
              data-search-input="true"
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                if (highlightedLine !== null) onClearHighlight();
              }}
              placeholder="Search messages, keywords, trace IDs, or line numbers..."
              aria-label="Search log entries"
              className="w-full rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#0a0c10] py-1.5 pl-9 pr-8 font-mono text-xs text-neutral-900 dark:text-[#e6eaf2] placeholder:text-neutral-400 dark:placeholder:text-[#5d687d] focus:border-blue-500 focus:outline-none"
            />
            {searchQuery && (
              <button
                type="button"
                onClick={() => setSearchQuery('')}
                aria-label="Clear search query"
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-neutral-400 hover:bg-neutral-200 dark:hover:bg-[#1c212c] hover:text-neutral-800 dark:hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={serviceFilter}
              onChange={(e) => setServiceFilter(e.target.value)}
              aria-label="Filter by service"
              className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#0a0c10] px-2.5 py-1.5 text-xs text-neutral-800 dark:text-neutral-200 focus:border-blue-500 focus:outline-none"
            >
              <option value="ALL">All services ({services.length})</option>
              {services.map((svc) => (
                <option key={svc} value={svc}>
                  {svc}
                </option>
              ))}
            </select>

            {stackTraceCount > 0 && (
              <button
                type="button"
                aria-pressed={stackTraceOnly}
                onClick={() => setStackTraceOnly((s) => !s)}
                className={`rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  stackTraceOnly
                    ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-blue-300'
                    : 'border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#0a0c10] text-neutral-700 dark:text-[#94a0b8] hover:border-blue-500'
                }`}
              >
                Stack traces ({stackTraceCount})
              </button>
            )}

            <div className="flex items-center gap-0.5 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f1f3f6] dark:bg-[#0a0c10] p-0.5">
              <button
                type="button"
                aria-pressed={viewMode === 'flat'}
                onClick={() => setViewMode('flat')}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                  viewMode === 'flat'
                    ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                    : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-neutral-100'
                }`}
              >
                <List className="h-3.5 w-3.5" />
                Stream
              </button>
              <button
                type="button"
                aria-pressed={viewMode === 'grouped'}
                onClick={() => setViewMode('grouped')}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                  viewMode === 'grouped'
                    ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                    : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-neutral-100'
                }`}
              >
                <Layers className="h-3.5 w-3.5" />
                Grouped ({groupedEntries.length})
              </button>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-0.5 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f1f3f6] dark:bg-[#0a0c10] p-0.5">
            {levelTabs.map((lvl) => {
              const label =
                lvl === 'INFO'
                  ? 'INFO/DBG'
                  : lvl === 'CRITICAL'
                    ? 'CRIT/FATAL'
                    : lvl;
              return (
                <button
                  key={lvl}
                  type="button"
                  aria-pressed={levelFilter === lvl}
                  onClick={() => setLevelFilter(lvl)}
                  className={`rounded px-2.5 py-1 font-mono text-[11px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                    levelFilter === lvl
                      ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                      : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-neutral-100'
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <label className="text-neutral-500 dark:text-[#8693ab]" htmlFor="ts-from">
              From
            </label>
            <input
              id="ts-from"
              type="text"
              value={fromTime}
              onChange={(e) => setFromTime(e.target.value)}
              aria-invalid={invalidFrom}
              placeholder="2026-12-21T08:40:00Z"
              className={`w-40 rounded-md border bg-[#f9fafb] dark:bg-[#0a0c10] px-2.5 py-1 font-mono text-[11px] text-neutral-800 dark:text-[#e6eaf2] placeholder:text-neutral-400 dark:placeholder:text-[#5d687d] focus:border-blue-500 focus:outline-none ${
                invalidFrom ? 'border-red-500' : 'border-[#cfd6e1] dark:border-[#2f3747]'
              }`}
            />
            <label className="text-neutral-500 dark:text-[#8693ab]" htmlFor="ts-to">
              To
            </label>
            <input
              id="ts-to"
              type="text"
              value={toTime}
              onChange={(e) => setToTime(e.target.value)}
              aria-invalid={invalidTo}
              placeholder="2026-12-21T09:00:00Z"
              className={`w-40 rounded-md border bg-[#f9fafb] dark:bg-[#0a0c10] px-2.5 py-1 font-mono text-[11px] text-neutral-800 dark:text-[#e6eaf2] placeholder:text-neutral-400 dark:placeholder:text-[#5d687d] focus:border-blue-500 focus:outline-none ${
                invalidTo ? 'border-red-500' : 'border-[#cfd6e1] dark:border-[#2f3747]'
              }`}
            />
            {hasActiveFilters && (
              <button
                type="button"
                onClick={resetAllFilters}
                className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
              >
                Reset
              </button>
            )}
          </div>
        </div>

        {(invalidFrom || invalidTo) && (
          <p role="alert" className="text-[11px] text-red-600 dark:text-red-400">
            Enter a valid ISO-8601 timestamp (e.g. 2026-12-21T08:40:00Z) for range filtering.
          </p>
        )}

        {highlightedLine !== null && (
          <div className="animate-panel-expand flex items-center justify-between rounded-md border border-blue-500/35 bg-blue-500/10 px-3 py-1.5 text-xs text-blue-700 dark:text-blue-200">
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
        <div className="space-y-2">
          {groupedEntries.length === 0 ? (
            <EmptyState
              title="No matching pattern groups"
              description="Try broadening your severity filter, clearing the search query, or adjusting the timestamp range."
              actionLabel={hasActiveFilters ? 'Reset all filters' : undefined}
              onAction={hasActiveFilters ? resetAllFilters : undefined}
            />
          ) : (
            groupedEntries.map((group) => {
              const isOpen = expandedGroups.has(group.key);
              return (
                <div
                  key={group.key}
                  className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] overflow-hidden"
                >
                  <button
                    type="button"
                    aria-expanded={isOpen}
                    onClick={() => toggleGroup(group.key)}
                    className="flex w-full items-center justify-between gap-4 px-4 py-3 text-left transition-colors hover:bg-[#f9fafb] dark:hover:bg-[#141821]"
                  >
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex items-center gap-2 font-mono text-xs">
                        <span className={`font-semibold ${SEVERITY_META[group.level].textClass}`}>
                          {group.level}
                        </span>
                        <span className="text-neutral-400">·</span>
                        <span className="tabular-nums text-neutral-700 dark:text-[#c7d0e0]">
                          {group.entries.length} occurrence{group.entries.length === 1 ? '' : 's'}
                        </span>
                      </div>
                      <p className="truncate font-mono text-xs text-neutral-700 dark:text-[#b4bfd3]">
                        {group.template}
                      </p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <CopyButton
                        text={group.entries[0]?.raw ?? group.template}
                        label="Copy"
                        title="Copy representative log line"
                        successMessage="Copied representative log line"
                        onNotify={onNotify}
                      />
                      {isOpen ? (
                        <ChevronDown className="h-4 w-4 text-neutral-400" />
                      ) : (
                        <ChevronRight className="h-4 w-4 text-neutral-400" />
                      )}
                    </div>
                  </button>
                  {isOpen && (
                    <div className="animate-panel-expand border-t border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] divide-y divide-[#e3e7ed] dark:divide-[#1a1f29]">
                      {group.entries.slice(0, 20).map((entry) => (
                        <div
                          key={entry.lineNumber}
                          className="flex items-start justify-between gap-4 px-4 py-2 font-mono text-xs"
                        >
                          <div className="min-w-0 flex-1">
                            <span className="mr-3 tabular-nums text-neutral-500">
                              L{entry.lineNumber}
                            </span>
                            <span className="mr-3 text-neutral-500 dark:text-[#7a869e]">
                              {formatTs(entry.timestamp, settings.timestampFormat)}
                            </span>
                            <span className="text-neutral-800 dark:text-[#e6eaf2] break-words">
                              <HighlightedMessage
                                text={entry.message}
                                searchQuery={searchQuery}
                                searchRegex={searchRegex}
                              />
                            </span>
                          </div>
                          <button
                            type="button"
                            onClick={() => {
                              setViewMode('flat');
                              setExpandedLines((prev) => new Set(prev).add(entry.lineNumber));
                              const idx = filteredEntries.findIndex(
                                (e) => e.lineNumber === entry.lineNumber
                              );
                              if (idx >= 0) setPage(Math.floor(idx / pageSize) + 1);
                              scrollToLine(entry.lineNumber);
                            }}
                            className="text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
                          >
                            View context
                          </button>
                        </div>
                      ))}
                      {group.entries.length > 20 && (
                        <div className="px-4 py-2 text-[11px] font-mono text-neutral-500 dark:text-[#7a869e]">
                          Showing first 20 of {group.entries.length} occurrences. Switch to Stream view to inspect all.
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      ) : (
        <div className="overflow-hidden rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a]">
          <div className="max-h-[620px] overflow-auto">
            <table className="w-full border-collapse text-left font-mono text-xs">
              <thead className="sticky top-0 z-10 border-b border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#141821] text-neutral-600 dark:text-[#8693ab]">
                <tr>
                  <th className="w-20 px-3 py-2.5 font-medium" aria-sort={getAriaSort('lineNumber')}>
                    <button
                      type="button"
                      onClick={() => toggleSort('lineNumber')}
                      className="inline-flex items-center gap-1 hover:text-neutral-900 dark:hover:text-white"
                    >
                      Line
                      {renderSortIcon('lineNumber')}
                    </button>
                  </th>
                  <th className="w-48 px-3 py-2.5 font-medium" aria-sort={getAriaSort('timestamp')}>
                    <button
                      type="button"
                      onClick={() => toggleSort('timestamp')}
                      className="inline-flex items-center gap-1 hover:text-neutral-900 dark:hover:text-white"
                    >
                      Timestamp
                      {renderSortIcon('timestamp')}
                    </button>
                  </th>
                  <th className="w-24 px-3 py-2.5 font-medium" aria-sort={getAriaSort('level')}>
                    <button
                      type="button"
                      onClick={() => toggleSort('level')}
                      className="inline-flex items-center gap-1 hover:text-neutral-900 dark:hover:text-white"
                    >
                      Level
                      {renderSortIcon('level')}
                    </button>
                  </th>
                  <th className="w-36 px-3 py-2.5 font-medium" aria-sort={getAriaSort('service')}>
                    <button
                      type="button"
                      onClick={() => toggleSort('service')}
                      className="inline-flex items-center gap-1 hover:text-neutral-900 dark:hover:text-white"
                    >
                      Service
                      {renderSortIcon('service')}
                    </button>
                  </th>
                  <th className="px-3 py-2.5 font-medium">Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
                {pagedEntries.length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
                      className="px-4 py-12 text-center font-sans text-xs text-neutral-500 dark:text-[#8693ab] space-y-2.5"
                    >
                      <p className="text-sm font-medium text-neutral-900 dark:text-white">
                        No log entries match the active filters
                      </p>
                      <p className="text-xs text-neutral-500 dark:text-[#8693ab]">
                        Try clearing your search query, switching severity to ALL, or removing the timestamp range.
                      </p>
                      {hasActiveFilters && (
                        <button
                          type="button"
                          onClick={resetAllFilters}
                          className="mt-2 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] hover:border-blue-500"
                        >
                          Reset all filters
                        </button>
                      )}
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
                            ? 'bg-blue-500/12'
                            : isExpanded
                              ? 'bg-[#f9fafb] dark:bg-[#131720]'
                              : 'hover:bg-[#f9fafb] dark:hover:bg-[#141821]'
                        }`}
                      >
                        <td className="px-3 py-2 tabular-nums text-neutral-500">
                          <button
                            type="button"
                            onClick={() => toggleExpand(entry.lineNumber)}
                            aria-expanded={isExpanded}
                            aria-label={`${isExpanded ? 'Collapse' : 'Expand'} log entry line ${entry.lineNumber}`}
                            className="inline-flex items-center gap-1 text-neutral-600 dark:text-[#94a0b8] hover:text-neutral-900 dark:hover:text-white"
                          >
                            {isExpanded ? (
                              <ChevronDown className="h-3.5 w-3.5" />
                            ) : (
                              <ChevronRight className="h-3.5 w-3.5" />
                            )}
                            <span>
                              {entry.endLineNumber && entry.endLineNumber > entry.lineNumber
                                ? `${entry.lineNumber}–${entry.endLineNumber}`
                                : entry.lineNumber}
                            </span>
                          </button>
                        </td>
                        <td className="px-3 py-2 tabular-nums text-neutral-500 dark:text-[#8693ab] whitespace-nowrap">
                          {formatTs(entry.timestamp, settings.timestampFormat)}
                        </td>
                        <td
                          className={`px-3 py-2 font-semibold whitespace-nowrap ${SEVERITY_META[entry.level].textClass}`}
                        >
                          {entry.level}
                        </td>
                        <td className="px-3 py-2 text-neutral-700 dark:text-[#b4bfd3] truncate max-w-[160px]">
                          <button
                            type="button"
                            onClick={() => setServiceFilter(entry.service)}
                            title={`Filter by ${entry.service}`}
                            className="hover:text-blue-600 dark:hover:text-blue-400 hover:underline truncate max-w-full text-left"
                          >
                            {entry.service}
                          </button>
                        </td>
                        <td className="px-3 py-2 text-neutral-900 dark:text-[#e6eaf2] break-words">
                          <button
                            type="button"
                            onClick={() => toggleExpand(entry.lineNumber)}
                            className="text-left w-full"
                          >
                            <HighlightedMessage
                              text={entry.message}
                              searchQuery={searchQuery}
                              searchRegex={searchRegex}
                            />
                            {entry.errorCode && !isExpanded && (
                              <span className="ml-2 font-mono text-[10px] font-medium text-orange-700 dark:text-orange-300">
                                [{entry.errorCode}]
                              </span>
                            )}
                            {entry.stackTrace && !isExpanded && (
                              <span className="ml-2 font-sans text-[10px] font-medium text-neutral-500 dark:text-[#7a869e]">
                                [stack trace]
                              </span>
                            )}
                            {entry.parseWarning && !isExpanded && (
                              <span className="ml-2 font-sans text-[10px] font-medium text-amber-700 dark:text-amber-300">
                                [parse warning]
                              </span>
                            )}
                          </button>

                          {isExpanded && (
                            <div className="animate-panel-expand mt-2.5 space-y-2.5 border-t border-[#e3e7ed] dark:border-[#232936] pt-2.5 text-[11px] text-neutral-600 dark:text-[#94a0b8]">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-3">
                                  <span>
                                    Source:{' '}
                                    <button
                                      type="button"
                                      onClick={() => setServiceFilter(entry.service)}
                                      className="font-semibold text-neutral-800 dark:text-white hover:text-blue-600 dark:hover:text-blue-400 hover:underline"
                                    >
                                      {entry.service}
                                    </button>
                                  </span>
                                  {entry.errorCode && (
                                    <span>
                                      Code:{' '}
                                      <span className="font-semibold text-orange-700 dark:text-orange-300">
                                        {entry.errorCode}
                                      </span>
                                    </span>
                                  )}
                                  {entry.sourceFormat && (
                                    <span>
                                      Format:{' '}
                                      <span className="text-neutral-800 dark:text-[#e6eaf2]">
                                        {entry.sourceFormat}
                                      </span>
                                    </span>
                                  )}
                                  {entry.traceId && (
                                    <span>
                                      Trace ID:{' '}
                                      <button
                                        type="button"
                                        onClick={() => setSearchQuery(entry.traceId ?? '')}
                                        className="font-semibold text-blue-600 dark:text-blue-400 hover:underline"
                                      >
                                        {entry.traceId}
                                      </button>
                                    </span>
                                  )}
                                </div>
                                <div className="inline-flex flex-wrap items-center gap-1.5">
                                  <CopyButton
                                    text={entry.raw}
                                    label="Copy raw"
                                    successMessage={`Copied line ${entry.lineNumber}`}
                                    onNotify={onNotify}
                                  />
                                  <CopyButton
                                    text={() => JSON.stringify(entry, null, 2)}
                                    label="Copy JSON"
                                    successMessage={`Copied line ${entry.lineNumber} as JSON`}
                                    onNotify={onNotify}
                                  />
                                  <button
                                    type="button"
                                    onClick={() => onInspectLineInTimeline(entry.lineNumber)}
                                    className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2 py-1 font-sans text-[11px] font-medium text-neutral-800 dark:text-neutral-200 transition-colors hover:border-blue-500"
                                  >
                                    Timeline context
                                  </button>
                                  {onAskAiAboutEvent && (
                                    <button
                                      type="button"
                                      onClick={() => onAskAiAboutEvent(entry)}
                                      className="inline-flex items-center gap-1 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2 py-1 font-sans text-[11px] font-medium text-neutral-800 dark:text-neutral-200 transition-colors hover:border-blue-500"
                                    >
                                      <MessageSquare className="h-3 w-3 text-blue-500" />
                                      Ask AI
                                    </button>
                                  )}
                                </div>
                              </div>

                              {entry.parseWarning && (
                                <p className="font-mono text-[11px] text-amber-700 dark:text-amber-300">
                                  Parse warning: {entry.parseWarning}
                                </p>
                              )}

                              {settings.showNormalizedTemplates && entry.normalizedMessage && (
                                <div>
                                  <span className="text-neutral-500">Pattern template: </span>
                                  <span className="text-neutral-800 dark:text-[#e6eaf2]">
                                    {entry.normalizedMessage}
                                  </span>
                                </div>
                              )}

                              {entry.stackTrace && (
                                <div className="space-y-1">
                                  <div className="flex items-center justify-between gap-2">
                                    <span className="text-neutral-500">Stack trace:</span>
                                    <CopyButton
                                      text={entry.stackTrace}
                                      label="Copy trace"
                                      successMessage="Stack trace copied"
                                      onNotify={onNotify}
                                    />
                                  </div>
                                  <pre className="max-h-56 overflow-auto whitespace-pre-wrap rounded-md border border-red-500/25 bg-[#f9fafb] dark:bg-[#0a0c10] p-2.5 text-[11px] leading-relaxed text-neutral-800 dark:text-[#e6eaf2]">
                                    {entry.stackTrace}
                                  </pre>
                                </div>
                              )}

                              <div>
                                <span className="text-neutral-500">Original log entry:</span>
                                <pre className="mt-1 overflow-x-auto whitespace-pre-wrap rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0a0c10] p-2.5 text-[11px] text-neutral-800 dark:text-[#e6eaf2]">
                                  {entry.raw}
                                </pre>
                              </div>

                              {contextLines.length > 1 && (
                                <div>
                                  <span className="text-neutral-500">
                                    Surrounding context (±3 lines):
                                  </span>
                                  <div className="mt-1 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0a0c10] divide-y divide-[#e3e7ed] dark:divide-[#1a1f29]">
                                    {contextLines.map((ctx) => (
                                      <button
                                        key={ctx.lineNumber}
                                        type="button"
                                        onClick={() => onInspectLineInTimeline(ctx.lineNumber)}
                                        className={`flex w-full gap-3 px-2.5 py-1.5 text-left transition-colors ${
                                          ctx.lineNumber === entry.lineNumber
                                            ? 'bg-blue-500/12 font-semibold text-neutral-900 dark:text-white'
                                            : 'text-neutral-600 dark:text-[#8693ab] hover:bg-neutral-100 dark:hover:bg-[#141821]'
                                        }`}
                                      >
                                        <span className="w-10 shrink-0 tabular-nums text-neutral-500">
                                          L{ctx.lineNumber}
                                        </span>
                                        <span
                                          className={`w-16 shrink-0 ${SEVERITY_META[ctx.level].textClass}`}
                                        >
                                          {ctx.level}
                                        </span>
                                        <span className="truncate">{ctx.message}</span>
                                      </button>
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

          {/* Pagination */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#141821] px-4 py-2.5 text-xs text-neutral-600 dark:text-[#8693ab]">
            <div aria-live="polite" className="font-mono tabular-nums">
              Showing {filteredEntries.length === 0 ? 0 : (safePage - 1) * pageSize + 1}–
              {Math.min(safePage * pageSize, filteredEntries.length)} of{' '}
              {filteredEntries.length.toLocaleString()} entries
            </div>

            <div className="flex items-center gap-3">
              <select
                value={pageSize}
                onChange={(e) => setPageSize(Number(e.target.value))}
                aria-label="Rows per page"
                className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#0a0c10] px-2 py-1 font-mono text-xs text-neutral-800 dark:text-[#e6eaf2]"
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
                  className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] p-1 text-neutral-700 dark:text-neutral-300 transition-colors hover:border-blue-500 disabled:opacity-40"
                >
                  <ChevronLeft className="h-4 w-4" />
                </button>
                <span className="px-2 font-mono tabular-nums text-neutral-800 dark:text-white">
                  {safePage} / {totalPages}
                </span>
                <button
                  type="button"
                  disabled={safePage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  aria-label="Next page"
                  className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] p-1 text-neutral-700 dark:text-neutral-300 transition-colors hover:border-blue-500 disabled:opacity-40"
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
