import { useEffect, useMemo, useRef, useState } from 'react';
import { ChevronDown, ChevronRight, Search } from 'lucide-react';
import type { InvestigationRecord, LogLevel, ParsedLogEntry } from '../types/logsense';

interface LogExplorerViewProps {
  investigation: InvestigationRecord | null;
  highlightedLine: number | null;
  onClearHighlight: () => void;
  onNavigateUpload: () => void;
}

const SEVERITY_TEXT_COLORS: Record<LogLevel, string> = {
  FATAL: 'text-rose-400',
  CRITICAL: 'text-red-400',
  ERROR: 'text-orange-400',
  WARNING: 'text-amber-400',
  INFO: 'text-emerald-400',
  DEBUG: 'text-sky-400',
  UNKNOWN: 'text-slate-400',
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

export function LogExplorerView({
  investigation,
  highlightedLine,
  onClearHighlight,
  onNavigateUpload,
}: LogExplorerViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [levelFilter, setLevelFilter] = useState<'ALL' | LogLevel>('ALL');
  const [serviceFilter, setServiceFilter] = useState<string>('ALL');
  const [expandedLines, setExpandedLines] = useState<Set<number>>(new Set());
  const rowRefs = useRef<Map<number, HTMLTableRowElement>>(new Map());

  // Reset filters when switching to a highlighted line so the target line is visible
  useEffect(() => {
    if (highlightedLine !== null) {
      setLevelFilter('ALL');
      setServiceFilter('ALL');
      setSearchQuery('');
      const timer = setTimeout(() => {
        const el = rowRefs.current.get(highlightedLine);
        el?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }, 60);
      return () => clearTimeout(timer);
    }
  }, [highlightedLine]);

  const services = useMemo(() => {
    if (!investigation) return [];
    return investigation.summary.services.map((s) => s.name);
  }, [investigation]);

  const filteredEntries = useMemo(() => {
    if (!investigation) return [];
    const q = searchQuery.trim().toLowerCase();

    return investigation.logEntries.filter((entry) => {
      if (levelFilter !== 'ALL' && entry.level !== levelFilter) return false;
      if (serviceFilter !== 'ALL' && entry.service !== serviceFilter) return false;
      if (q) {
        const hay =
          `${entry.lineNumber} ${entry.service} ${entry.level} ${entry.message} ${entry.stackTrace ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [investigation, levelFilter, serviceFilter, searchQuery]);

  if (!investigation) {
    return (
      <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-10 text-center space-y-3">
        <h2 className="text-base font-semibold text-white">No Log File Loaded</h2>
        <p className="text-xs text-slate-400">
          Upload a log file or load a sample incident to inspect parsed entries and stack traces.
        </p>
        <button
          type="button"
          onClick={onNavigateUpload}
          className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500"
        >
          Upload Logs
        </button>
      </div>
    );
  }

  const toggleExpand = (lineNumber: number) => {
    setExpandedLines((prev) => {
      const next = new Set(prev);
      if (next.has(lineNumber)) next.delete(lineNumber);
      else next.add(lineNumber);
      return next;
    });
  };

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-4 space-y-3">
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
              placeholder="Search log messages, stack traces, trace IDs, or line numbers..."
              className="w-full rounded-lg border border-slate-700 bg-[#0b111d] py-2 pl-9 pr-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-2">
            <select
              value={serviceFilter}
              onChange={(e) => setServiceFilter(e.target.value)}
              aria-label="Filter by service"
              className="rounded-lg border border-slate-700 bg-[#0b111d] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
            >
              <option value="ALL">All Services ({services.length})</option>
              {services.map((svc) => (
                <option key={svc} value={svc}>
                  {svc}
                </option>
              ))}
            </select>

            <span className="font-mono text-xs tabular-nums text-slate-400 whitespace-nowrap">
              {filteredEntries.length.toLocaleString()} /{' '}
              {investigation.logEntries.length.toLocaleString()} rows
            </span>
          </div>
        </div>

        {/* Severity segmented control */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-[#090d16] p-1">
            {LEVEL_TABS.map((lvl) => (
              <button
                key={lvl}
                type="button"
                onClick={() => setLevelFilter(lvl)}
                className={`rounded-md px-2.5 py-1 font-mono text-[11px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                  levelFilter === lvl
                    ? 'bg-slate-800 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {lvl}
              </button>
            ))}
          </div>

          {highlightedLine !== null && (
            <button
              type="button"
              onClick={onClearHighlight}
              className="text-xs text-blue-400 hover:text-blue-300 whitespace-nowrap"
            >
              Highlighted Line {highlightedLine} · Clear
            </button>
          )}
        </div>
      </div>

      {/* High-density log table */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#0b111d]">
        <div className="max-h-[640px] overflow-auto">
          <table className="w-full border-collapse text-left font-mono text-xs">
            <thead className="sticky top-0 z-10 border-b border-slate-800 bg-[#0f1624] text-slate-400">
              <tr>
                <th className="w-16 px-3 py-2.5 font-medium">Line</th>
                <th className="w-48 px-3 py-2.5 font-medium">Timestamp</th>
                <th className="w-24 px-3 py-2.5 font-medium">Level</th>
                <th className="w-36 px-3 py-2.5 font-medium">Service</th>
                <th className="px-3 py-2.5 font-medium">Message</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filteredEntries.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-10 text-center font-sans text-xs text-slate-400">
                    No log entries match the active filters.
                  </td>
                </tr>
              ) : (
                filteredEntries.slice(0, 1000).map((entry: ParsedLogEntry) => {
                  const isHighlighted = highlightedLine === entry.lineNumber;
                  const hasDetail = Boolean(entry.stackTrace || entry.traceId);
                  const isExpanded = expandedLines.has(entry.lineNumber);

                  return (
                    <tr
                      key={entry.lineNumber}
                      ref={(el) => {
                        if (el) rowRefs.current.set(entry.lineNumber, el);
                        else rowRefs.current.delete(entry.lineNumber);
                      }}
                      className={`align-top transition-colors ${
                        isHighlighted
                          ? 'bg-blue-500/15 ring-1 ring-inset ring-blue-500/50'
                          : 'hover:bg-slate-800/35'
                      }`}
                    >
                      <td className="px-3 py-2 tabular-nums text-slate-500">
                        <div className="flex items-center gap-1">
                          {hasDetail ? (
                            <button
                              type="button"
                              onClick={() => toggleExpand(entry.lineNumber)}
                              aria-label={`Toggle details for line ${entry.lineNumber}`}
                              className="text-slate-400 hover:text-white"
                            >
                              {isExpanded ? (
                                <ChevronDown className="h-3.5 w-3.5" />
                              ) : (
                                <ChevronRight className="h-3.5 w-3.5" />
                              )}
                            </button>
                          ) : (
                            <span className="w-3.5" />
                          )}
                          <span>{entry.lineNumber}</span>
                        </div>
                      </td>
                      <td className="px-3 py-2 tabular-nums text-slate-400 whitespace-nowrap">
                        {entry.timestamp ? entry.timestamp.replace('T', ' ').replace('Z', '') : '—'}
                      </td>
                      <td className={`px-3 py-2 font-semibold whitespace-nowrap ${SEVERITY_TEXT_COLORS[entry.level]}`}>
                        {entry.level}
                      </td>
                      <td className="px-3 py-2 text-slate-300 truncate max-w-[160px]">
                        {entry.service}
                      </td>
                      <td className="px-3 py-2 text-slate-200 break-words">
                        <div>{entry.message}</div>
                        {isExpanded && (
                          <div className="mt-2 space-y-1.5 border-t border-slate-800 pt-2 text-[11px] text-slate-400">
                            {entry.traceId && (
                              <div>
                                <span className="text-slate-500">trace_id: </span>
                                <span className="text-blue-300">{entry.traceId}</span>
                              </div>
                            )}
                            {entry.stackTrace && (
                              <pre className="whitespace-pre-wrap rounded-md bg-[#090d16] p-2.5 text-[11px] text-slate-300 border border-slate-800">
                                {entry.stackTrace}
                              </pre>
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
        {filteredEntries.length > 1000 && (
          <div className="border-t border-slate-800 bg-[#0f1624] px-4 py-2 text-xs text-slate-400">
            Showing first 1,000 matching rows. Refine your search or severity filter to narrow further.
          </div>
        )}
      </div>
    </div>
  );
}
