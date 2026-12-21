import { useMemo, useState } from 'react';
import { FolderOpen, Search, Trash2 } from 'lucide-react';
import type { InvestigationListItem } from '../types/logsense';

interface HistoryViewProps {
  history: InvestigationListItem[];
  activeId: string | null;
  onOpen: (id: string) => void;
  onDelete: (id: string) => void;
  onNavigateUpload: () => void;
}

export function HistoryView({
  history,
  activeId,
  onOpen,
  onDelete,
  onNavigateUpload,
}: HistoryViewProps) {
  const [query, setQuery] = useState('');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return history;
    return history.filter(
      (item) =>
        item.fileName.toLowerCase().includes(q) ||
        item.probableRootCause.toLowerCase().includes(q) ||
        item.status.toLowerCase().includes(q)
    );
  }, [history, query]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-4 shadow-xs dark:shadow-none">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Investigation History (SQLite)
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Reopen saved investigations, check incident statuses, or remove old entries.
          </p>
        </div>

        <div className="relative min-w-[240px]">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by file, root cause, or status..."
            className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] py-2 pl-9 pr-3 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
          />
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-10 text-center space-y-3 shadow-xs dark:shadow-none">
          <p className="text-sm font-medium text-slate-900 dark:text-white">
            {history.length === 0
              ? 'No investigations recorded yet'
              : 'No saved investigations match your filter'}
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Uploaded files and sample scenario runs are automatically persisted to SQLite.
          </p>
          {history.length === 0 && (
            <button
              type="button"
              onClick={onNavigateUpload}
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500"
            >
              Start First Investigation
            </button>
          )}
        </div>
      ) : (
        <div className="overflow-hidden rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] shadow-xs dark:shadow-none">
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] text-slate-500 dark:text-slate-400">
                  <th className="px-4 py-3 font-medium">File &amp; Timestamp</th>
                  <th className="px-4 py-3 font-medium">Probable Root Cause</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 text-right font-medium">Entries</th>
                  <th className="px-4 py-3 text-right font-medium">Errors</th>
                  <th className="px-4 py-3 text-right font-medium">Critical</th>
                  <th className="px-4 py-3 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                {filtered.map((item) => {
                  const isActive = item.id === activeId;
                  return (
                    <tr
                      key={item.id}
                      className={`transition-colors ${
                        isActive
                          ? 'bg-blue-50 dark:bg-blue-500/10'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/30'
                      }`}
                    >
                      <td className="px-4 py-3">
                        <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                          {item.fileName}
                        </div>
                        <div className="mt-0.5 text-[11px] text-slate-500 font-mono tabular-nums">
                          {new Date(item.createdAt).toLocaleString()} · {item.fileFormat.toUpperCase()} ·{' '}
                          {item.analysisMode === 'gemini' ? 'Gemini' : 'Local'}
                        </div>
                      </td>
                      <td className="px-4 py-3 max-w-md text-slate-600 dark:text-slate-300">
                        <p className="line-clamp-2">{item.probableRootCause}</p>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap capitalize">
                        <span
                          className={`font-medium ${
                            item.status === 'resolved'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : item.status === 'investigating'
                                ? 'text-blue-600 dark:text-blue-400'
                                : 'text-amber-600 dark:text-amber-400'
                          }`}
                        >
                          {item.status}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {item.totalEntries.toLocaleString()}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-orange-600 dark:text-orange-400">
                        {item.errorCount.toLocaleString()}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-red-600 dark:text-red-400">
                        {item.criticalCount.toLocaleString()}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => onOpen(item.id)}
                            className="inline-flex items-center gap-1 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-100 hover:bg-blue-600 hover:border-blue-600 hover:text-white whitespace-nowrap transition-colors"
                          >
                            <FolderOpen className="h-3.5 w-3.5" />
                            Reopen
                          </button>
                          <button
                            type="button"
                            onClick={() => onDelete(item.id)}
                            aria-label={`Delete ${item.fileName}`}
                            className="rounded-md border border-slate-200 dark:border-slate-700 p-1.5 text-slate-400 hover:border-red-500/60 hover:text-red-600 dark:hover:text-red-400"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
