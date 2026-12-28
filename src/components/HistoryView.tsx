import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  Download,
  FolderOpen,
  GitCompare,
  History as HistoryIcon,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import type {
  HistoricalAnalytics,
  IncidentCategory,
  InvestigationListItem,
  InvestigationRecord,
  InvestigationStatus,
} from '../types/logsense';
import { HistoricalAnalyticsSection } from './HistoricalAnalyticsSection';
import { ReportsView } from './ReportsView';
import { EmptyState, PageHeader, STATUS_META } from './ui/DesignSystem';

export type HistoryStatusFilter = 'all' | 'active' | InvestigationStatus;

const CATEGORIES: IncidentCategory[] = [
  'Database',
  'Memory & Performance',
  'Network & Connectivity',
  'Authentication & Security',
  'Configuration',
  'Dependency / Timeout',
  'Resource Exhaustion',
  'Application Error',
  'Uncategorized',
];

interface HistoryViewProps {
  history: InvestigationListItem[];
  activeInvestigation: InvestigationRecord | null;
  activeId: string | null;
  analytics: HistoricalAnalytics | null;
  analyticsLoading: boolean;
  initialStatusFilter?: HistoryStatusFilter;
  onRefreshAnalytics?: () => void;
  onCompare?: (sourceId: string, targetId: string) => void;
  onOpen: (id: string) => void;
  onDelete: (id: string) => void;
  onNavigateUpload: () => void;
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

export function HistoryView({
  history,
  activeInvestigation,
  activeId,
  analytics,
  analyticsLoading,
  initialStatusFilter = 'all',
  onRefreshAnalytics,
  onCompare,
  onOpen,
  onDelete,
  onNavigateUpload,
  onNotify,
}: HistoryViewProps) {
  const [subView, setSubView] = useState<'list' | 'analytics'>('list');
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<HistoryStatusFilter>(initialStatusFilter);
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | IncidentCategory>('ALL');
  const [verifiedOnly, setVerifiedOnly] = useState(false);
  const [approvedOnly, setApprovedOnly] = useState(false);
  const [regressionOnly, setRegressionOnly] = useState(false);
  const [pendingDeleteId, setPendingDeleteId] = useState<string | null>(null);

  useEffect(() => {
    setStatusFilter(initialStatusFilter);
  }, [initialStatusFilter]);

  useEffect(() => {
    if (subView === 'analytics') {
      onRefreshAnalytics?.();
    }
  }, [subView, onRefreshAnalytics]);

  const statusCounts = useMemo(() => {
    const counts = { all: history.length, active: 0, open: 0, investigating: 0, resolved: 0 };
    for (const item of history) {
      counts[item.status] += 1;
      if (item.status !== 'resolved') counts.active += 1;
    }
    return counts;
  }, [history]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return history.filter((item) => {
      if (statusFilter === 'active' && item.status === 'resolved') return false;
      if (
        statusFilter !== 'all' &&
        statusFilter !== 'active' &&
        item.status !== statusFilter
      ) {
        return false;
      }
      if (categoryFilter !== 'ALL' && (item.category ?? 'Uncategorized') !== categoryFilter) {
        return false;
      }
      if (verifiedOnly && !item.verifiedRootCause) return false;
      if (approvedOnly && !item.approvedResolution) return false;
      if (regressionOnly && !item.isRegression) return false;
      if (!q) return true;
      const hay = [
        item.fileName,
        item.probableRootCause,
        item.verifiedRootCause ?? '',
        item.approvedResolution ?? '',
        item.category ?? '',
        item.status,
        ...(item.services ?? []),
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [history, query, statusFilter, categoryFilter, verifiedOnly, approvedOnly, regressionOnly]);

  const regressionCount = useMemo(
    () => history.filter((h) => h.isRegression).length,
    [history]
  );

  return (
    <div className="space-y-5">
      <PageHeader
        title="Analysis History"
        description="Search past investigations, track recurring incidents and regressions, compare against active cases, and store verified root causes & approved resolutions."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <div
              role="group"
              aria-label="History view mode"
              className="inline-flex items-center gap-0.5 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f1f3f6] dark:bg-[#0a0c10] p-0.5"
            >
              <button
                type="button"
                aria-pressed={subView === 'list'}
                onClick={() => setSubView('list')}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                  subView === 'list'
                    ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                    : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-white'
                }`}
              >
                <HistoryIcon className="h-3.5 w-3.5" />
                Investigations
              </button>
              <button
                type="button"
                aria-pressed={subView === 'analytics'}
                onClick={() => setSubView('analytics')}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                  subView === 'analytics'
                    ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                    : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-white'
                }`}
              >
                <BarChart3 className="h-3.5 w-3.5" />
                Recurring &amp; Analytics
              </button>
            </div>

            {subView === 'list' && (
              <div className="relative min-w-[230px]">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-neutral-400 dark:text-[#7a869e]" />
                <input
                  type="text"
                  data-search-input="true"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search files, causes, fixes, services..."
                  aria-label="Filter saved investigations"
                  className="w-full rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#10131a] py-1.5 pl-8 pr-8 text-xs text-neutral-900 dark:text-[#e6eaf2] placeholder:text-neutral-400 dark:placeholder:text-[#7a869e] focus:border-blue-500 focus:outline-none"
                />
                {query && (
                  <button
                    type="button"
                    onClick={() => setQuery('')}
                    aria-label="Clear search filter"
                    className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-neutral-400 hover:bg-neutral-200 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            )}
          </div>
        }
      />

      {subView === 'analytics' ? (
        <HistoricalAnalyticsSection
          analytics={analytics}
          loading={analyticsLoading}
          onFilterByCategory={(cat) => {
            setCategoryFilter(cat);
            setSubView('list');
          }}
          onOpenInvestigation={onOpen}
          onNavigateUpload={onNavigateUpload}
        />
      ) : (
        <>
          {/* Status, Category & Knowledge Filters */}
          {history.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2.5">
              <div
                role="group"
                aria-label="Filter investigations by status"
                className="inline-flex flex-wrap items-center gap-0.5 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f1f3f6] dark:bg-[#0a0c10] p-0.5"
              >
                {(
                  [
                    { id: 'all', label: 'All' },
                    { id: 'active', label: 'Active' },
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

              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value as 'ALL' | IncidentCategory)}
                  aria-label="Filter investigations by category"
                  className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#10131a] px-2.5 py-1.5 text-xs text-neutral-800 dark:text-neutral-200"
                >
                  <option value="ALL">All categories</option>
                  {CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>

                <button
                  type="button"
                  aria-pressed={verifiedOnly}
                  onClick={() => setVerifiedOnly((v) => !v)}
                  className={`rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                    verifiedOnly
                      ? 'border-emerald-500/60 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                      : 'border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#10131a] text-neutral-600 dark:text-[#94a0b8] hover:border-blue-500'
                  }`}
                >
                  Verified cause
                </button>

                <button
                  type="button"
                  aria-pressed={approvedOnly}
                  onClick={() => setApprovedOnly((v) => !v)}
                  className={`rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                    approvedOnly
                      ? 'border-blue-500/60 bg-blue-500/12 text-blue-700 dark:text-blue-300'
                      : 'border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#10131a] text-neutral-600 dark:text-[#94a0b8] hover:border-blue-500'
                  }`}
                >
                  Approved fix
                </button>

                {regressionCount > 0 && (
                  <button
                    type="button"
                    aria-pressed={regressionOnly}
                    onClick={() => setRegressionOnly((v) => !v)}
                    className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                      regressionOnly
                        ? 'border-amber-500/60 bg-amber-500/15 text-amber-800 dark:text-amber-200'
                        : 'border-amber-500/40 bg-amber-500/8 text-amber-700 dark:text-amber-300 hover:border-amber-500'
                    }`}
                  >
                    <AlertTriangle className="h-3 w-3" />
                    Regressions ({regressionCount})
                  </button>
                )}
              </div>
            </div>
          )}

          {filtered.length === 0 ? (
            <EmptyState
              title={
                history.length === 0
                  ? 'No saved investigations yet'
                  : 'No matching investigations found'
              }
              description={
                history.length === 0
                  ? 'Uploaded files and sample scenario runs are saved automatically in your isolated workspace so you can learn from past incidents.'
                  : 'Try clearing your search term, category, or knowledge filters to inspect all saved records.'
              }
              actionLabel={history.length === 0 ? 'Upload first log file' : 'Reset filters'}
              onAction={
                history.length === 0
                  ? onNavigateUpload
                  : () => {
                      setQuery('');
                      setStatusFilter('all');
                      setCategoryFilter('ALL');
                      setVerifiedOnly(false);
                      setApprovedOnly(false);
                      setRegressionOnly(false);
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
                      <th className="px-4 py-2.5 font-medium">Category</th>
                      <th className="px-4 py-2.5 font-medium">Root cause &amp; knowledge</th>
                      <th className="px-4 py-2.5 font-medium">Status</th>
                      <th className="px-4 py-2.5 text-right font-medium">Err / Crit</th>
                      <th className="px-4 py-2.5 text-right font-medium">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
                    {filtered.map((item) => {
                      const isActive = item.id === activeId;
                      const statusMeta = STATUS_META[item.status] ?? STATUS_META.open;
                      const isConfirming = pendingDeleteId === item.id;
                      const canCompareWithActive =
                        Boolean(activeId) && activeId !== item.id && Boolean(onCompare);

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
                            <button
                              type="button"
                              onClick={() => onOpen(item.id)}
                              className="text-left group"
                            >
                              <div className="flex flex-wrap items-center gap-1.5 font-mono font-medium text-neutral-900 dark:text-[#e6eaf2] group-hover:text-blue-600 dark:group-hover:text-blue-400">
                                <span>{item.fileName}</span>
                                {item.isRegression && (
                                  <span
                                    title={
                                      item.regressionOfFileName
                                        ? `Matches previously resolved ${item.regressionOfFileName}`
                                        : 'Matches a previously resolved incident'
                                    }
                                    className="inline-flex items-center gap-0.5 text-[10px] font-medium text-amber-600 dark:text-amber-400"
                                  >
                                    <AlertTriangle className="h-3 w-3" />
                                    Regression
                                  </span>
                                )}
                              </div>
                              <div className="mt-0.5 text-[11px] text-neutral-500 dark:text-[#7a869e] font-mono tabular-nums">
                                {new Date(item.createdAt).toLocaleString()} ·{' '}
                                {item.totalEntries.toLocaleString()} lines ·{' '}
                                {item.analysisMode === 'gemini' ? 'Gemini' : 'Local'}
                              </div>
                            </button>
                          </td>
                          <td className="px-4 py-3 whitespace-nowrap text-neutral-700 dark:text-[#c7d0e0]">
                            {item.category ?? 'Uncategorized'}
                          </td>
                          <td className="px-4 py-3 max-w-md text-neutral-600 dark:text-[#94a0b8] space-y-1">
                            <p className="line-clamp-2">
                              {item.verifiedRootCause ? (
                                <span className="text-neutral-900 dark:text-[#e6eaf2]">
                                  <CheckCircle2 className="mr-1 inline h-3 w-3 text-emerald-500" />
                                  {item.verifiedRootCause}
                                </span>
                              ) : (
                                item.probableRootCause
                              )}
                            </p>
                            {item.approvedResolution && (
                              <p className="text-[11px] text-emerald-700 dark:text-emerald-400 truncate">
                                Approved fix: {item.approvedResolution}
                              </p>
                            )}
                          </td>
                          <td className="px-4 py-3 whitespace-nowrap">
                            <span className={`font-medium ${statusMeta.textClass}`}>
                              {statusMeta.label}
                            </span>
                          </td>
                          <td className="px-4 py-3 text-right font-mono tabular-nums whitespace-nowrap">
                            <span className="text-orange-600 dark:text-orange-400">
                              {item.errorCount.toLocaleString()}
                            </span>
                            <span className="mx-1 text-neutral-400">/</span>
                            <span className="text-red-600 dark:text-red-400">
                              {item.criticalCount.toLocaleString()}
                            </span>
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
                                {canCompareWithActive && activeId && (
                                  <button
                                    type="button"
                                    onClick={() => onCompare?.(activeId, item.id)}
                                    title="Compare with active investigation"
                                    className="inline-flex items-center gap-1 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2 py-1 text-xs font-medium text-neutral-700 dark:text-[#c7d0e0] hover:border-blue-500 whitespace-nowrap"
                                  >
                                    <GitCompare className="h-3.5 w-3.5" />
                                    Compare
                                  </button>
                                )}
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
                                  onClick={() => onNotify?.('info', 'Downloading PDF report', item.fileName)}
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
              onNotify={onNotify}
            />
          )}
        </>
      )}
    </div>
  );
}
