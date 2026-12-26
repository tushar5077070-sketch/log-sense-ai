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
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] px-5 py-4">
        <div>
          <h1 className="text-base font-semibold text-neutral-900 dark:text-white">
            Saved investigations
          </h1>
          <p className="text-xs text-neutral-600 dark:text-neutral-400">
            Reopen past SQLite investigations or clean up older entries.
          </p>
        </div>

        <div className="relative min-w-[240px]">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-neutral-400" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by file, cause, or status..."
            aria-label="Filter saved investigations"
            className="w-full rounded-md border border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#0f1115] py-1.5 pl-8 pr-3 text-xs text-neutral-900 dark:text-neutral-100 placeholder:text-neutral-400 dark:placeholder:text-neutral-500"
          />
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-10 text-center space-y-3">
          <p className="text-sm font-medium text-neutral-900 dark:text-white">
            {history.length === 0
              ? 'No saved investigations yet'
              : 'No investigations match your filter'}
          </p>
          <p className="text-xs text-neutral-600 dark:text-neutral-400">
            Uploaded files and sample scenario runs are saved automatically.
          </p>
          {history.length === 0 && (
            <button
              type="button"
              onClick={onNavigateUpload}
              className="rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500"
            >
              Upload first log file
            </button>
          )}
        </div>
      ) : (
        <div className="overflow-hidden rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920]">
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#0f1115] text-neutral-500 dark:text-neutral-400">
                  <th className="px-4 py-2.5 font-medium">File</th>
                  <th className="px-4 py-2.5 font-medium">Probable root cause</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 text-right font-medium">Entries</th>
                  <th className="px-4 py-2.5 text-right font-medium">Errors</th>
                  <th className="px-4 py-2.5 text-right font-medium">Critical</th>
                  <th className="px-4 py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-200 dark:divide-[#222732]">
                {filtered.map((item) => {
                  const isActive = item.id === activeId;
                  return (
                    <tr
                      key={item.id}
                      className={
                        isActive
                          ? 'bg-blue-500/8'
                          : 'hover:bg-neutral-50 dark:hover:bg-[#1b1f27]'
                      }
                    >
                      <td className="px-4 py-3">
                        <div className="font-mono font-medium text-neutral-900 dark:text-neutral-100">
                          {item.fileName}
                        </div>
                        <div className="mt-0.5 text-[11px] text-neutral-500 font-mono tabular-nums">
                          {new Date(item.createdAt).toLocaleString()} · {item.fileFormat.toUpperCase()} ·{' '}
                          {item.analysisMode === 'gemini' ? 'Gemini' : 'Local'}
                        </div>
                      </td>
                      <td className="px-4 py-3 max-w-md text-neutral-600 dark:text-neutral-300">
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
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-neutral-700 dark:text-neutral-300">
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
                            className="inline-flex items-center gap-1 rounded-md border border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#1b1f27] px-2.5 py-1 text-xs font-medium text-neutral-800 dark:text-neutral-100 hover:border-blue-500 whitespace-nowrap"
                          >
                            <FolderOpen className="h-3.5 w-3.5" />
                            Open
                          </button>
                          <button
                            type="button"
                            onClick={() => onDelete(item.id)}
                            aria-label={`Delete ${item.fileName}`}
                            className="rounded-md border border-neutral-300 dark:border-[#2e3442] p-1 text-neutral-500 hover:border-red-500 hover:text-red-600 dark:hover:text-red-400"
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
