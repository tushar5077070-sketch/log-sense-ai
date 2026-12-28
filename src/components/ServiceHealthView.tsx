import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  ArrowUpDown,
  GitBranch,
  MessageSquare,
  Search,
  Table2,
  X,
} from 'lucide-react';
import { buildServiceDependencyMap } from '../lib/serviceDependencyEngine';
import type {
  InvestigationRecord,
  LogLevel,
  ParsedLogEntry,
  ServiceDependencyMap,
} from '../types/logsense';
import { ServiceDependencyGraph } from './ServiceDependencyGraph';
import { ServiceDetailsPanel } from './ServiceDetailsPanel';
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
  const [activeTab, setActiveTab] = useState<'graph' | 'propagation' | 'matrix'>('graph');
  const [edgeFilter, setEdgeFilter] = useState<'all' | 'observed' | 'inferred'>('all');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);

  const dependencyMap = useMemo<ServiceDependencyMap | null>(() => {
    if (!investigation) return null;
    return investigation.serviceDependencyMap ?? buildServiceDependencyMap(investigation.logEntries);
  }, [investigation]);

  // Select the most relevant failing/origin node by default when switching investigations
  useEffect(() => {
    if (!dependencyMap || dependencyMap.nodes.length === 0) {
      setSelectedNodeId(null);
      setSelectedEdgeId(null);
      return;
    }
    const defaultNode =
      dependencyMap.nodes.find((n) => n.propagationRole === 'likely-origin') ??
      dependencyMap.nodes.find((n) => n.status === 'Critical') ??
      dependencyMap.nodes.find((n) => n.status === 'Degraded') ??
      dependencyMap.nodes[0];
    setSelectedNodeId(defaultNode?.id ?? null);
    setSelectedEdgeId(null);
    setEdgeFilter('all');
  }, [investigation?.id, dependencyMap]);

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
  const observedEdgeCount = dependencyMap?.summary.observedEdgeCount ?? 0;
  const inferredEdgeCount = dependencyMap?.summary.inferredEdgeCount ?? 0;

  const selectedNode =
    dependencyMap?.nodes.find((n) => n.id === selectedNodeId) ?? null;
  const selectedEdge =
    dependencyMap?.edges.find((e) => e.id === selectedEdgeId) ?? null;

  const handleSelectNode = (nodeId: string) => {
    setSelectedNodeId(nodeId);
    setSelectedEdgeId(null);
  };

  const handleSelectEdge = (edgeId: string) => {
    setSelectedEdgeId(edgeId);
    setSelectedNodeId(null);
  };

  const handleOpenServiceInGraph = (serviceName: string) => {
    const id = serviceName.trim().toLowerCase();
    const match = dependencyMap?.nodes.find((n) => n.id === id);
    if (match) {
      handleSelectNode(match.id);
      setActiveTab('graph');
    }
  };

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
        title="Service Health & Dependencies"
        description={`Evidence-based service topology and health computed from ${investigation.summary.totalEntries.toLocaleString()} parsed log entries in ${investigation.fileName}.`}
        actions={
          <div className="flex items-center gap-0.5 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f1f3f6] dark:bg-[#0a0c10] p-0.5">
            {(
              [
                { id: 'graph', label: 'Dependency Map', icon: GitBranch },
                {
                  id: 'propagation',
                  label: `Propagation (${dependencyMap?.propagationPaths.length ?? 0})`,
                  icon: Activity,
                },
                { id: 'matrix', label: 'Health Matrix', icon: Table2 },
              ] as const
            ).map((tab) => {
              const Icon = tab.icon;
              return (
                <button
                  key={tab.id}
                  type="button"
                  aria-pressed={activeTab === tab.id}
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    activeTab === tab.id
                      ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                      : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-neutral-100'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {tab.label}
                </button>
              );
            })}
          </div>
        }
      />

      <section aria-label="Service dependency and health summary" className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <MetricCard
          label="Services observed"
          value={(dependencyMap?.summary.observedServiceCount ?? serviceRows.length).toLocaleString()}
          meta={
            dependencyMap && dependencyMap.summary.externalDependencyCount > 0
              ? `+${dependencyMap.summary.externalDependencyCount} explicit external target(s)`
              : 'From parsed log metadata'
          }
          onClick={() => {
            setStatusFilter('ALL');
            setActiveTab('matrix');
          }}
        />
        <MetricCard
          label="Critical / degraded"
          value={(criticalServices + degradedServices).toLocaleString()}
          meta={`${criticalServices} critical · ${degradedServices} degraded`}
          toneClass={
            criticalServices > 0
              ? 'text-red-600 dark:text-red-400'
              : degradedServices > 0
                ? 'text-orange-600 dark:text-orange-400'
                : 'text-emerald-600 dark:text-emerald-400'
          }
          hoverBorderClass="hover:border-red-500/70"
          onClick={() => {
            setStatusFilter(criticalServices > 0 ? 'Critical' : degradedServices > 0 ? 'Degraded' : 'ALL');
            setActiveTab('matrix');
          }}
        />
        <MetricCard
          label="Observed links"
          value={observedEdgeCount.toLocaleString()}
          meta="Metadata, call ref, or shared trace"
          toneClass="text-blue-600 dark:text-blue-400"
          hoverBorderClass="hover:border-blue-500/70"
          onClick={() => {
            setEdgeFilter('observed');
            setActiveTab('graph');
          }}
        />
        <MetricCard
          label="Inferred links"
          value={inferredEdgeCount.toLocaleString()}
          meta="Timing / error-code overlap (verify)"
          toneClass={inferredEdgeCount > 0 ? 'text-amber-600 dark:text-amber-400' : 'text-neutral-900 dark:text-white'}
          hoverBorderClass="hover:border-amber-500/70"
          onClick={() => {
            setEdgeFilter('inferred');
            setActiveTab('graph');
          }}
        />
      </section>

      {/* Propagation Assessment Banner */}
      {dependencyMap && (
        <div
          className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 text-xs ${
            dependencyMap.summary.isMultiServiceFailure
              ? 'border-red-500/35 bg-red-500/5 text-neutral-800 dark:text-[#e6eaf2]'
              : 'border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] text-neutral-700 dark:text-[#b4bfd3]'
          }`}
        >
          <div className="space-y-0.5 min-w-0 flex-1">
            <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-neutral-500 dark:text-[#8693ab]">
              {dependencyMap.summary.isMultiServiceFailure
                ? 'Cross-service failure assessment'
                : 'Service failure scope'}
            </span>
            <p className="font-medium leading-relaxed">
              {dependencyMap.summary.propagationAssessment}
            </p>
          </div>
          {dependencyMap.summary.likelyOriginServices.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 shrink-0">
              {dependencyMap.summary.likelyOriginServices.slice(0, 3).map((svc) => (
                <button
                  key={svc}
                  type="button"
                  onClick={() => handleOpenServiceInGraph(svc)}
                  className="rounded-md border border-red-500/40 bg-red-500/10 px-2.5 py-1 font-mono text-[11px] font-medium text-red-700 dark:text-red-300 hover:bg-red-500/20"
                >
                  Inspect {svc} →
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 1: Interactive Service Dependency Map + Side Details Panel */}
      {activeTab === 'graph' && dependencyMap && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_340px] items-start">
          <SectionCard
            title="Service dependency graph"
            subtitle="Layered caller → dependency view constructed strictly from real log evidence"
          >
            <ServiceDependencyGraph
              map={dependencyMap}
              selectedNodeId={selectedNodeId}
              selectedEdgeId={selectedEdgeId}
              onSelectNode={handleSelectNode}
              onSelectEdge={handleSelectEdge}
              edgeFilter={edgeFilter}
              onChangeEdgeFilter={setEdgeFilter}
            />
          </SectionCard>

          <ServiceDetailsPanel
            selectedNode={selectedNode}
            selectedEdge={selectedEdge}
            allNodes={dependencyMap.nodes}
            allEdges={dependencyMap.edges}
            logEntries={investigation.logEntries}
            onClose={() => {
              setSelectedNodeId(null);
              setSelectedEdgeId(null);
            }}
            onSelectNode={handleSelectNode}
            onSelectEdge={handleSelectEdge}
            onOpenExplorerForService={onOpenExplorerForService}
            onInspectLine={onInspectLine}
            onAskAiAboutEvent={onAskAiAboutEvent}
            onNotify={onNotify}
          />
        </div>
      )}

      {/* TAB 2: Propagation Paths & Cross-Service Correlated Events */}
      {activeTab === 'propagation' && dependencyMap && (
        <div className="space-y-5">
          <SectionCard
            title="Potential upstream & downstream failure paths"
            subtitle="Distinguishes observed trace-linked flows from inferred timing or error-code correlations"
            noPadding
          >
            {dependencyMap.propagationPaths.length === 0 ? (
              <div className="p-8 text-center text-xs text-neutral-500 dark:text-[#8693ab]">
                No multi-service failure propagation paths were detected in these logs.
              </div>
            ) : (
              <div className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
                {dependencyMap.propagationPaths.map((path) => (
                  <div key={path.id} className="px-5 py-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                            path.classification === 'observed'
                              ? 'border-blue-500/40 bg-blue-500/10 text-blue-600 dark:text-blue-400'
                              : 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                          }`}
                        >
                          {path.classification}
                        </span>
                        <h4 className="font-mono text-xs font-semibold text-neutral-900 dark:text-white">
                          {path.title}
                        </h4>
                      </div>
                      <CopyButton
                        text={`${path.title} (${path.classification})\n${path.summary}\n${path.steps.map((s) => `- ${s.service} [${s.level}] L${s.lineNumber}: ${s.message}`).join('\n')}`}
                        label="Copy path"
                        successMessage="Propagation path copied"
                        onNotify={onNotify}
                      />
                    </div>
                    <p className="text-xs text-neutral-600 dark:text-[#94a0b8]">{path.summary}</p>
                    <div className="flex flex-col md:flex-row md:items-stretch gap-2 overflow-x-auto pb-1">
                      {path.steps.map((step, idx) => (
                        <div key={`${path.id}-${idx}`} className="flex flex-col md:flex-row items-center gap-2 shrink-0">
                          <div className="w-full md:w-64 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0a0c10] p-3 space-y-1">
                            <div className="flex items-center justify-between gap-2 font-mono text-[10px]">
                              <span className="uppercase text-neutral-500 dark:text-[#7a869e]">
                                {step.roleInPath === 'origin'
                                  ? 'Earlier signal'
                                  : step.roleInPath === 'downstream-impact'
                                    ? 'Later / impacted'
                                    : 'Intermediate'}
                              </span>
                              <button
                                type="button"
                                onClick={() => onInspectLine(step.lineNumber)}
                                className="text-blue-600 dark:text-blue-400 hover:underline"
                              >
                                L{step.lineNumber}
                              </button>
                            </div>
                            <button
                              type="button"
                              onClick={() => handleOpenServiceInGraph(step.service)}
                              className="font-mono text-xs font-semibold text-neutral-900 dark:text-white hover:text-blue-500"
                            >
                              {step.service}
                            </button>
                            <p className="text-[11px] font-mono text-neutral-600 dark:text-[#94a0b8] line-clamp-2">
                              {step.message}
                            </p>
                          </div>
                          {idx < path.steps.length - 1 && (
                            <ArrowRight
                              className={`h-4 w-4 shrink-0 ${
                                path.classification === 'observed'
                                  ? 'text-blue-500'
                                  : 'text-amber-500'
                              }`}
                            />
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </SectionCard>

          <SectionCard
            title="Cross-service correlated events"
            subtitle="Individual log events linked across services via trace ID, explicit reference, error code, or timing window"
            noPadding
          >
            {dependencyMap.correlatedEvents.length === 0 ? (
              <div className="p-8 text-center text-xs text-neutral-500 dark:text-[#8693ab]">
                No cross-service event correlations found in these logs.
              </div>
            ) : (
              <div className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
                {dependencyMap.correlatedEvents.map((ev) => (
                  <div key={ev.id} className="px-5 py-3 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                        <span className={SEVERITY_META[ev.level].textClass}>{ev.level}</span>
                        <span className="text-neutral-900 dark:text-white font-semibold">
                          {ev.service}
                        </span>
                        <ArrowRight className="h-3 w-3 text-neutral-400" />
                        <span className="text-neutral-600 dark:text-[#94a0b8]">
                          {ev.relatedServices.join(', ')}
                        </span>
                        <span
                          className={
                            ev.relationshipType === 'observed'
                              ? 'text-blue-600 dark:text-blue-400'
                              : 'text-amber-600 dark:text-amber-400'
                          }
                        >
                          [{ev.relationshipType} · {ev.correlationKind}]
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => onInspectLine(ev.lineNumber)}
                        className="font-mono text-[11px] text-blue-600 dark:text-blue-400 hover:underline shrink-0"
                      >
                        Inspect L{ev.lineNumber} →
                      </button>
                    </div>
                    <p className="font-mono text-[11px] text-neutral-700 dark:text-[#b4bfd3] break-words">
                      {ev.message}
                    </p>
                    <p className="text-[11px] text-neutral-500 dark:text-[#7a869e]">{ev.rationale}</p>
                  </div>
                ))}
              </div>
            )}
          </SectionCard>
        </div>
      )}

      {/* TAB 3: Existing Health Matrix & Failure Chains */}
      {activeTab === 'matrix' && (
      <>
      <SectionCard
        title="Service reliability matrix"
        subtitle="Click any service name to inspect its dependencies, or use actions to jump to filtered logs and AI"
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
                      <button
                        type="button"
                        onClick={() => handleOpenServiceInGraph(row.name)}
                        className="hover:text-blue-600 dark:hover:text-blue-400 hover:underline text-left"
                      >
                        {row.name}
                      </button>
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
      </>
      )}
    </div>
  );
}
