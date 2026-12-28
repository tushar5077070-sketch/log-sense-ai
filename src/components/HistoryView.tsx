import { useMemo, useState } from 'react';
import { Download, FolderOpen, Search, Trash2 } from 'lucide-react';
import type {
  InvestigationListItem,
  InvestigationRecord,
  InvestigationStatus,
} from '../types/logsense';
import { ReportsView } from './ReportsView';
import { EmptyState, PageHeader, STATUS_META } from './ui/DesignSystem';

interface HistoryViewProps {
  history: InvestigationListItem[];
  activeInvestigation: InvestigationRecord | null;
  activeId: string | null;
  onOpen: (id: string) => void;
  onDelete: (id: string) => void;
  onNavigateUpload: () => void;
}

export function HistoryView({
  history,
  activeInvestigation,
  activeId,
  onOpen,
  onDelete,
  onNavigateUpload,
}: HistoryViewProps) {
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | InvestigationStatus>('all');
  const [pendingDeleteId, setPendingDeleteId] = useState<string | null>(null);

  const statusCounts = useMemo(() => {
    const counts = { all: history.length, open: 0, investigating: 0, resolved: 0 };
    for (const item of history) {
      counts[item.status] += 1;
    }
    return counts;
  }, [history]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return history.filter((item) => {
      if (statusFilter !== 'all' && item.status !== statusFilter) return false;
      if (!q) return true;
      return (
        item.fileName.toLowerCase().includes(q) ||
        item.probableRootCause.toLowerCase().includes(q) ||
        item.status.toLowerCase().includes(q)
      );
    });
  }, [history, query, statusFilter]);

  return (
    <div className="space-y-5">
      <PageHeader
        title="Analysis History"
        description="Reopen past investigations, export PDF/JSON dossiers, or remove older records from server-side SQLite storage."
        actions={
          <div className="relative min-w-[240px]">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-neutral-400 dark:text-[#7a869e]" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by file, cause, or status..."
              aria-label="Filter saved investigations"
              className="w-full rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#10131a] py-1.5 pl-8 pr-3 text-xs text-neutral-900 dark:text-[#e6eaf2] placeholder:text-neutral-400 dark:placeholder:text-[#7a869e] focus:border-blue-500 focus:outline-none"
            />
          </div>
        }
      />

      {/* Status Filter Tabs */}
      {history.length > 0 && (
        <div
          role="group"
          aria-label="Filter investigations by status"
          className="inline-flex flex-wrap items-center gap-0.5 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f1f3f6] dark:bg-[#0a0c10] p-0.5"
        >
          {(
            [
              { id: 'all', label: 'All' },
              { id: 'open', label: 'Open' },
              { id: 'investigating', label: 'Investigating' },
              { id: 'resolved', label: 'Resolved' },
            ] as const
          ).map((tab) => {
            const active = statusFilter === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                aria-pressed={active}
                onClick={() => setStatusFilter(tab.id)}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                  active
                    ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                    : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-white'
                }`}
              >
                <span>{tab.label}</span>
                <span className="font-mono text-[11px] tabular-nums text-neutral-400 dark:text-[#7a869e]">
                  {statusCounts[tab.id]}
                </span>
              </button>
            );
          })}
        </div>
      )}

      {filtered.length === 0 ? (
        <EmptyState
          title={
            history.length === 0
              ? 'No saved investigations yet'
              : 'No investigations match your filter'
          }
          description={
            history.length === 0
              ? 'Uploaded files and sample scenario runs are saved automatically.'
              : 'Try clearing your search term or switching the status filter.'
          }
          actionLabel={history.length === 0 ? 'Upload first log file' : 'Clear filters'}
          onAction={
            history.length === 0
              ? onNavigateUpload
              : () => {
                  setQuery('');
                  setStatusFilter('all');
                }
          }
        />
      ) : (
        <div className="overflow-hidden rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a]">
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] text-neutral-500 dark:text-[#8693ab]">
                  <th className="px-4 py-2.5 font-medium">File</th>
                  <th className="px-4 py-2.5 font-medium">Probable root cause</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 text-right font-medium">Entries</th>
                  <th className="px-4 py-2.5 text-right font-medium">Errors</th>
                  <th className="px-4 py-2.5 text-right font-medium">Critical</th>
                  <th className="px-4 py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
                {filtered.map((item) => {
                  const isActive = item.id === activeId;
                  const statusMeta = STATUS_META[item.status] ?? STATUS_META.open;
                  const isConfirming = pendingDeleteId === item.id;

                  return (
                    <tr
                      key={item.id}
                      className={`transition-colors ${
                        isActive
                          ? 'bg-blue-500/8'
                          : 'hover:bg-[#f9fafb] dark:hover:bg-[#161a23]'
                      }`}
                    >
                      <td className="px-4 py-3">
                        <div className="font-mono font-medium text-neutral-900 dark:text-[#e6eaf2]">
                          {item.fileName}
                        </div>
                        <div className="mt-0.5 text-[11px] text-neutral-500 dark:text-[#7a869e] font-mono tabular-nums">
                          {new Date(item.createdAt).toLocaleString()} ·{' '}
                          {item.fileFormat.toUpperCase()} ·{' '}
                          {item.analysisMode === 'gemini' ? 'Gemini' : 'Local'}
                        </div>
                      </td>
                      <td className="px-4 py-3 max-w-md text-neutral-600 dark:text-[#94a0b8]">
                        <p className="line-clamp-2">{item.probableRootCause}</p>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span className={`font-medium ${statusMeta.textClass}`}>
                          {statusMeta.label}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-neutral-700 dark:text-[#c7d0e0]">
                        {item.totalEntries.toLocaleString()}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-orange-600 dark:text-orange-400">
                        {item.errorCount.toLocaleString()}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-red-600 dark:text-red-400">
                        {item.criticalCount.toLocaleString()}
                      </td>
                      <td className="px-4 py-3 text-right">
                        {isConfirming ? (
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => {
                                setPendingDeleteId(null);
                                onDelete(item.id);
                              }}
                              className="rounded-md bg-red-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-red-500 whitespace-nowrap"
                            >
                              Delete
                            </button>
                            <button
                              type="button"
                              onClick={() => setPendingDeleteId(null)}
                              className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2 py-1 text-xs font-medium text-neutral-700 dark:text-[#c7d0e0] hover:border-neutral-400 whitespace-nowrap"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => onOpen(item.id)}
                              className="inline-flex items-center gap-1 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2.5 py-1 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 whitespace-nowrap"
                            >
                              <FolderOpen className="h-3.5 w-3.5" />
                              Open
                            </button>
                            <a
                              href={`/api/investigations/${item.id}/report.pdf`}
                              download
                              title={`Download PDF report for ${item.fileName}`}
                              aria-label={`Download PDF report for ${item.fileName}`}
                              className="inline-flex items-center justify-center rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] p-1 text-neutral-600 dark:text-[#94a0b8] transition-colors hover:border-blue-500 hover:text-blue-600 dark:hover:text-blue-400"
                            >
                              <Download className="h-3.5 w-3.5" />
                            </a>
                            <button
                              type="button"
                              onClick={() => setPendingDeleteId(item.id)}
                              aria-label={`Delete ${item.fileName}`}
                              className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] p-1 text-neutral-500 dark:text-[#8693ab] transition-colors hover:border-red-500 hover:text-red-600 dark:hover:text-red-400"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Embedded Active Investigation Report Preview & Export */}
      {activeInvestigation && (
        <ReportsView
          investigation={activeInvestigation}
          onNavigateUpload={onNavigateUpload}
        />
      )}
    </div>
  );
}
