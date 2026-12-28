import { useMemo, useState } from 'react';
import { ArrowUpDown, MessageSquare, Search, X } from 'lucide-react';
import type { InvestigationRecord, LogLevel, ParsedLogEntry } from '../types/logsense';
import { CopyButton } from './ui/CopyButton';
import { EmptyState, MetricCard, PageHeader, SectionCard, SEVERITY_META } from './ui/DesignSystem';

interface ServiceHealthViewProps {
  investigation: InvestigationRecord | null;
  onOpenExplorerForService: (service: string, level: 'ALL' | LogLevel) => void;
  onInspectLine: (lineNumber: number) => void;
  onAskAiAboutEvent: (entry: ParsedLogEntry) => void;
  onNavigateUpload: () => void;
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

type SortField = 'errorRate' | 'errorCount' | 'totalLogs' | 'name';

interface ServiceHealthRow {
  name: string;
  totalLogs: number;
  criticalCount: number;
  errorCount: number;
  warningCount: number;
  infoCount: number;
  errorRate: number;
  status: 'Critical' | 'Degraded' | 'Warning' | 'Healthy';
  firstIssueEntry: ParsedLogEntry | null;
  topErrorMessage: string | null;
}

export function ServiceHealthView({
  investigation,
  onOpenExplorerForService,
  onInspectLine,
  onAskAiAboutEvent,
  onNavigateUpload,
  onNotify,
}: ServiceHealthViewProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'Critical' | 'Degraded' | 'Warning' | 'Healthy'>('ALL');
  const [sortBy, setSortBy] = useState<SortField>('errorRate');
  const [sortDesc, setSortDesc] = useState(true);

  const serviceRows = useMemo<ServiceHealthRow[]>(() => {
    if (!investigation) return [];

    const byService = new Map<
      string,
      {
        totalLogs: number;
        criticalCount: number;
        errorCount: number;
        warningCount: number;
        infoCount: number;
        firstIssueEntry: ParsedLogEntry | null;
        errorFreq: Map<string, { count: number; sample: string }>;
      }
    >();

    for (const entry of investigation.logEntries) {
      const stats = byService.get(entry.service) ?? {
        totalLogs: 0,
        criticalCount: 0,
        errorCount: 0,
        warningCount: 0,
        infoCount: 0,
        firstIssueEntry: null,
        errorFreq: new Map(),
      };

      stats.totalLogs += 1;
      if (entry.level === 'CRITICAL' || entry.level === 'FATAL') {
        stats.criticalCount += 1;
      } else if (entry.level === 'ERROR') {
        stats.errorCount += 1;
      } else if (entry.level === 'WARNING') {
        stats.warningCount += 1;
      } else if (entry.level === 'INFO' || entry.level === 'DEBUG') {
        stats.infoCount += 1;
      }

      if (
        entry.level === 'FATAL' ||
        entry.level === 'CRITICAL' ||
        entry.level === 'ERROR'
      ) {
        if (!stats.firstIssueEntry) stats.firstIssueEntry = entry;
        const tpl = entry.normalizedMessage || entry.message;
        const prev = stats.errorFreq.get(tpl);
        if (prev) prev.count += 1;
        else stats.errorFreq.set(tpl, { count: 1, sample: entry.message });
      }

      byService.set(entry.service, stats);
    }

    return Array.from(byService.entries()).map(([name, s]) => {
      const totalFailures = s.criticalCount + s.errorCount;
      const errorRate = s.totalLogs > 0 ? Number(((totalFailures / s.totalLogs) * 100).toFixed(1)) : 0;

      let status: ServiceHealthRow['status'] = 'Healthy';
      if (s.criticalCount > 0 || errorRate >= 40) status = 'Critical';
      else if (s.errorCount > 0) status = 'Degraded';
      else if (s.warningCount > 0) status = 'Warning';

      let topErrorMessage: string | null = null;
      let maxCount = 0;
      for (const freq of s.errorFreq.values()) {
        if (freq.count > maxCount) {
          maxCount = freq.count;
          topErrorMessage = freq.sample;
        }
      }

      return {
        name,
        totalLogs: s.totalLogs,
        criticalCount: s.criticalCount,
        errorCount: s.errorCount,
        warningCount: s.warningCount,
        infoCount: s.infoCount,
        errorRate,
        status,
        firstIssueEntry: s.firstIssueEntry,
        topErrorMessage,
      };
    });
  }, [investigation]);

  const filteredRows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return serviceRows
      .filter((row) => {
        if (statusFilter !== 'ALL' && row.status !== statusFilter) return false;
        if (
          q &&
          !row.name.toLowerCase().includes(q) &&
          !(row.topErrorMessage ?? '').toLowerCase().includes(q)
        ) {
          return false;
        }
        return true;
      })
      .sort((a, b) => {
        let diff = 0;
        if (sortBy === 'name') diff = a.name.localeCompare(b.name);
        else if (sortBy === 'totalLogs') diff = a.totalLogs - b.totalLogs;
        else if (sortBy === 'errorCount') {
          diff = a.errorCount + a.criticalCount - (b.errorCount + b.criticalCount);
        } else diff = a.errorRate - b.errorRate;
        return sortDesc ? -diff : diff;
      });
  }, [serviceRows, search, statusFilter, sortBy, sortDesc]);

  if (!investigation) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="Service Health"
          description="Break down error density, top failure patterns, and cross-service correlation chains per service."
        />
        <EmptyState
          title="No service telemetry loaded"
          description="Upload an application log file or analyze a sample scenario to compute health metrics for each service."
          actionLabel="Upload logs"
          onAction={onNavigateUpload}
        />
      </div>
    );
  }

  const criticalServices = serviceRows.filter((s) => s.status === 'Critical').length;
  const degradedServices = serviceRows.filter((s) => s.status === 'Degraded').length;
  const healthyServices = serviceRows.filter((s) => s.status === 'Healthy' || s.status === 'Warning').length;

  const toggleSort = (field: SortField) => {
    if (sortBy === field) setSortDesc((d) => !d);
    else {
      setSortBy(field);
      setSortDesc(field !== 'name');
    }
  };

  const statusTone = (status: ServiceHealthRow['status']) => {
    if (status === 'Critical') return 'text-red-600 dark:text-red-400';
    if (status === 'Degraded') return 'text-orange-600 dark:text-orange-400';
    if (status === 'Warning') return 'text-amber-600 dark:text-amber-400';
    return 'text-emerald-600 dark:text-emerald-400';
  };

  const statusBar = (status: ServiceHealthRow['status']) => {
    if (status === 'Critical') return 'bg-red-500';
    if (status === 'Degraded') return 'bg-orange-500';
    if (status === 'Warning') return 'bg-amber-500';
    return 'bg-emerald-500';
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Service Health"
        description={`Health breakdown computed from ${investigation.summary.totalEntries.toLocaleString()} parsed log entries in ${investigation.fileName}.`}
      />

      <section aria-label="Service health summary" className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <MetricCard
          label="Services observed"
          value={serviceRows.length.toLocaleString()}
          meta="Reset status filter →"
          onClick={() => setStatusFilter('ALL')}
        />
        <MetricCard
          label="Critical"
          value={criticalServices.toLocaleString()}
          meta="Critical/fatal or ≥40% error rate"
          toneClass={criticalServices > 0 ? 'text-red-600 dark:text-red-400' : 'text-neutral-900 dark:text-white'}
          hoverBorderClass="hover:border-red-500/70"
          onClick={() => setStatusFilter('Critical')}
        />
        <MetricCard
          label="Degraded"
          value={degradedServices.toLocaleString()}
          meta="Active error events"
          toneClass={degradedServices > 0 ? 'text-orange-600 dark:text-orange-400' : 'text-neutral-900 dark:text-white'}
          hoverBorderClass="hover:border-orange-500/70"
          onClick={() => setStatusFilter('Degraded')}
        />
        <MetricCard
          label="Healthy / warning"
          value={healthyServices.toLocaleString()}
          meta="Zero error-level failures"
          toneClass="text-emerald-600 dark:text-emerald-400"
          hoverBorderClass="hover:border-emerald-500/70"
          onClick={() => setStatusFilter('Healthy')}
        />
      </section>

      <SectionCard
        title="Service reliability matrix"
        subtitle="Click any service action to jump straight to its filtered logs, first error line, or AI investigation"
        noPadding
        action={
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-0.5 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f1f3f6] dark:bg-[#0a0c10] p-0.5">
              {(['ALL', 'Critical', 'Degraded', 'Warning', 'Healthy'] as const).map((status) => (
                <button
                  key={status}
                  type="button"
                  aria-pressed={statusFilter === status}
                  onClick={() => setStatusFilter(status)}
                  className={`rounded px-2.5 py-1 text-[11px] font-medium transition-colors whitespace-nowrap ${
                    statusFilter === status
                      ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                      : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-neutral-100'
                  }`}
                >
                  {status === 'ALL' ? 'All' : status}
                </button>
              ))}
            </div>

            <div className="relative min-w-[180px]">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-neutral-400" />
              <input
                type="text"
                data-search-input="true"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter services..."
                aria-label="Filter services"
                className="w-full rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#0a0c10] py-1.5 pl-8 pr-7 font-mono text-xs text-neutral-900 dark:text-[#e6eaf2] placeholder:text-neutral-400 dark:placeholder:text-[#5d687d] focus:border-blue-500 focus:outline-none"
              />
              {search && (
                <button
                  type="button"
                  onClick={() => setSearch('')}
                  aria-label="Clear service filter"
                  className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-neutral-400 hover:bg-neutral-200 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white"
                >
                  <X className="h-3 w-3" />
                </button>
              )}
            </div>
          </div>
        }
      >
        {filteredRows.length === 0 ? (
          <div className="p-8 text-center text-xs text-neutral-500 dark:text-[#8693ab]">
            No services match the active filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0d1016] text-neutral-500 dark:text-[#8693ab]">
                  <th
                    className="px-5 py-2.5 font-medium"
                    aria-sort={sortBy === 'name' ? (sortDesc ? 'descending' : 'ascending') : 'none'}
                  >
                    <button
                      type="button"
                      onClick={() => toggleSort('name')}
                      className="inline-flex items-center gap-1 hover:text-neutral-900 dark:hover:text-white"
                    >
                      Service
                      <ArrowUpDown className={`h-3 w-3 ${sortBy === 'name' ? 'text-blue-500' : 'opacity-60'}`} />
                    </button>
                  </th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th
                    className="px-4 py-2.5 font-medium min-w-[160px]"
                    aria-sort={sortBy === 'errorRate' ? (sortDesc ? 'descending' : 'ascending') : 'none'}
                  >
                    <button
                      type="button"
                      onClick={() => toggleSort('errorRate')}
                      className="inline-flex items-center gap-1 hover:text-neutral-900 dark:hover:text-white"
                    >
                      Error rate
                      <ArrowUpDown className={`h-3 w-3 ${sortBy === 'errorRate' ? 'text-blue-500' : 'opacity-60'}`} />
                    </button>
                  </th>
                  <th
                    className="px-4 py-2.5 text-right font-medium"
                    aria-sort={sortBy === 'errorCount' ? (sortDesc ? 'descending' : 'ascending') : 'none'}
                  >
                    <button
                      type="button"
                      onClick={() => toggleSort('errorCount')}
                      className="inline-flex items-center gap-1 hover:text-neutral-900 dark:hover:text-white"
                    >
                      Err / Crit
                      <ArrowUpDown className={`h-3 w-3 ${sortBy === 'errorCount' ? 'text-blue-500' : 'opacity-60'}`} />
                    </button>
                  </th>
                  <th
                    className="px-4 py-2.5 text-right font-medium"
                    aria-sort={sortBy === 'totalLogs' ? (sortDesc ? 'descending' : 'ascending') : 'none'}
                  >
                    <button
                      type="button"
                      onClick={() => toggleSort('totalLogs')}
                      className="inline-flex items-center gap-1 hover:text-neutral-900 dark:hover:text-white"
                    >
                      Logs
                      <ArrowUpDown className={`h-3 w-3 ${sortBy === 'totalLogs' ? 'text-blue-500' : 'opacity-60'}`} />
                    </button>
                  </th>
                  <th className="px-4 py-2.5 font-medium">Top failure signal</th>
                  <th className="px-5 py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
                {filteredRows.map((row) => (
                  <tr
                    key={row.name}
                    className="transition-colors hover:bg-[#f9fafb] dark:hover:bg-[#141821]"
                  >
                    <td className="px-5 py-3 font-mono font-medium text-neutral-900 dark:text-white whitespace-nowrap">
                      {row.name}
                    </td>
                    <td className={`px-4 py-3 font-medium whitespace-nowrap ${statusTone(row.status)}`}>
                      {row.status}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2.5">
                        <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-[#e3e7ed] dark:bg-[#1c212c]">
                          <div
                            className={`h-full rounded-full ${statusBar(row.status)}`}
                            style={{ width: `${row.errorRate > 0 ? Math.max(4, row.errorRate) : 100}%`, opacity: row.errorRate > 0 ? 1 : 0.35 }}
                          />
                        </div>
                        <span className="w-11 text-right font-mono text-[11px] tabular-nums text-neutral-700 dark:text-[#b4bfd3]">
                          {row.errorRate.toFixed(1)}%
                        </span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums whitespace-nowrap">
                      <span className={row.errorCount > 0 ? 'text-orange-600 dark:text-orange-400' : 'text-neutral-500'}>
                        {row.errorCount}
                      </span>
                      <span className="text-neutral-400 dark:text-neutral-600"> / </span>
                      <span className={row.criticalCount > 0 ? 'text-red-600 dark:text-red-400' : 'text-neutral-500'}>
                        {row.criticalCount}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums text-neutral-700 dark:text-[#b4bfd3]">
                      {row.totalLogs.toLocaleString()}
                    </td>
                    <td className="px-4 py-3 max-w-xs">
                      <p className="truncate font-mono text-[11px] text-neutral-600 dark:text-[#8693ab]">
                        {row.topErrorMessage ?? (row.warningCount > 0 ? `${row.warningCount} warning(s), no errors` : 'No errors recorded')}
                      </p>
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => onOpenExplorerForService(row.name, 'ALL')}
                          className="rounded border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2 py-1 text-[11px] font-medium text-neutral-800 dark:text-neutral-200 hover:border-blue-500"
                        >
                          Logs
                        </button>
                        {row.firstIssueEntry && (
                          <>
                            <button
                              type="button"
                              onClick={() => onInspectLine(row.firstIssueEntry!.lineNumber)}
                              className="rounded border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2 py-1 font-mono text-[11px] text-blue-600 dark:text-blue-400 hover:border-blue-500"
                            >
                              L{row.firstIssueEntry.lineNumber}
                            </button>
                            <CopyButton
                              text={row.firstIssueEntry.raw}
                              iconOnly
                              title={`Copy top error for ${row.name}`}
                              ariaLabel={`Copy top error for ${row.name}`}
                              successMessage={`Copied top error from ${row.name}`}
                              onNotify={onNotify}
                              className="rounded border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] p-1 text-neutral-600 dark:text-[#94a0b8] hover:border-blue-500 hover:text-neutral-900 dark:hover:text-white"
                            />
                            <button
                              type="button"
                              onClick={() => onAskAiAboutEvent(row.firstIssueEntry!)}
                              aria-label={`Ask AI about ${row.name}`}
                              title={`Ask AI about ${row.name}`}
                              className="rounded border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] p-1 text-neutral-600 dark:text-[#94a0b8] hover:border-blue-500 hover:text-blue-600 dark:hover:text-blue-400"
                            >
                              <MessageSquare className="h-3.5 w-3.5" />
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SectionCard>

      {/* Cross-service correlation chains */}
      {investigation.correlationChains.length > 0 && (
        <SectionCard
          title="Observed cross-service failure chains"
          subtitle="Precursor signals logged immediately prior to critical or recurring failures"
          noPadding
        >
          <div className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
            {investigation.correlationChains.slice(0, 5).map((chain) => (
              <div key={chain.id} className="px-5 py-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`font-mono font-semibold ${SEVERITY_META[chain.failureLevel].textClass}`}>
                      {chain.failureLevel}
                    </span>
                    <span className="text-neutral-400" aria-hidden="true">·</span>
                    <span className="font-mono text-neutral-900 dark:text-white">
                      {chain.failureService}
                    </span>
                    <span className="text-neutral-400" aria-hidden="true">·</span>
                    <span className="text-neutral-500 dark:text-[#8693ab]">
                      {chain.relatedServices.join(' → ')}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <CopyButton
                      text={`[${chain.failureLevel}] ${chain.failureService} (L${chain.failureLine}): ${chain.failureMessage}\nChain: ${chain.relatedServices.join(' -> ')}\n${chain.summary}`}
                      label="Copy"
                      successMessage="Failure chain copied"
                      onNotify={onNotify}
                    />
                    <button
                      type="button"
                      onClick={() => onInspectLine(chain.failureLine)}
                      className="font-mono text-[11px] text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
                    >
                      Inspect anchor L{chain.failureLine} →
                    </button>
                  </div>
                </div>
                <p className="font-mono text-xs text-neutral-700 dark:text-[#b4bfd3] break-words">
                  {chain.failureMessage}
                </p>
                <p className="text-[11px] text-neutral-500 dark:text-[#7a869e]">
                  {chain.summary} · Sequence confidence {chain.confidenceScore}%
                </p>
              </div>
            ))}
          </div>
        </SectionCard>
      )}
    </div>
  );
}
