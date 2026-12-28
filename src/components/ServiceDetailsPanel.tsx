import {
  ArrowDownLeft,
  ArrowRight,
  ArrowUpRight,
  Database,
  GitBranch,
  MessageSquare,
  Server,
  X,
} from 'lucide-react';
import type {
  LogLevel,
  ParsedLogEntry,
  ServiceDependencyEdge,
  ServiceDependencyNode,
} from '../types/logsense';
import { CopyButton } from './ui/CopyButton';
import { SEVERITY_META } from './ui/DesignSystem';

interface ServiceDetailsPanelProps {
  selectedNode: ServiceDependencyNode | null;
  selectedEdge: ServiceDependencyEdge | null;
  allNodes: ServiceDependencyNode[];
  allEdges: ServiceDependencyEdge[];
  logEntries: ParsedLogEntry[];
  onClose: () => void;
  onSelectNode: (nodeId: string) => void;
  onSelectEdge: (edgeId: string) => void;
  onOpenExplorerForService: (service: string, level: 'ALL' | LogLevel) => void;
  onInspectLine: (lineNumber: number) => void;
  onAskAiAboutEvent: (entry: ParsedLogEntry) => void;
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

const ROLE_META: Record<
  ServiceDependencyNode['propagationRole'],
  { label: string; className: string }
> = {
  'likely-origin': {
    label: 'Potential origin failure',
    className: 'text-red-600 dark:text-red-400 bg-red-500/10 border-red-500/30',
  },
  propagator: {
    label: 'Failure propagator',
    className: 'text-orange-600 dark:text-orange-400 bg-orange-500/10 border-orange-500/30',
  },
  'impacted-downstream': {
    label: 'Downstream impact',
    className: 'text-amber-600 dark:text-amber-400 bg-amber-500/10 border-amber-500/30',
  },
  'isolated-failure': {
    label: 'Isolated failure',
    className: 'text-blue-600 dark:text-blue-400 bg-blue-500/10 border-blue-500/30',
  },
  healthy: {
    label: 'No errors observed',
    className: 'text-emerald-600 dark:text-emerald-400 bg-emerald-500/10 border-emerald-500/30',
  },
};

const SIGNAL_LABEL: Record<ServiceDependencyEdge['primarySignal'], string> = {
  'explicit-metadata': 'Explicit log metadata',
  'explicit-message': 'Explicit message reference',
  'shared-trace': 'Shared trace ID',
  'shared-error-code': 'Shared error code (inferred)',
  'temporal-correlation': 'Temporal proximity (inferred)',
};

export function ServiceDetailsPanel({
  selectedNode,
  selectedEdge,
  allNodes,
  allEdges,
  logEntries,
  onClose,
  onSelectNode,
  onSelectEdge,
  onOpenExplorerForService,
  onInspectLine,
  onAskAiAboutEvent,
  onNotify,
}: ServiceDetailsPanelProps) {
  const findEntryByLine = (lineNumber: number | null) =>
    lineNumber !== null ? logEntries.find((e) => e.lineNumber === lineNumber) ?? null : null;

  if (selectedEdge) {
    const isObserved = selectedEdge.relationshipType === 'observed';
    const failureNote =
      selectedEdge.failureDirection === 'target-failed-first'
        ? `${selectedEdge.targetService} recorded failure evidence before ${selectedEdge.sourceService} (potential upstream cause → downstream impact).`
        : selectedEdge.failureDirection === 'source-failed-first'
          ? `${selectedEdge.sourceService} recorded failures before ${selectedEdge.targetService}; verify whether load or retries flowed outward.`
          : selectedEdge.failureDirection === 'both-failing'
            ? 'Both services recorded failures in overlapping or untimed windows — verify exact order using timestamps or tracing.'
            : 'No error-level failures correlated across this dependency link.';

    return (
      <aside
        aria-label="Dependency link details"
        className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 space-y-4"
      >
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0 space-y-1">
            <div className="flex items-center gap-2 text-[11px] font-mono">
              <GitBranch className={`h-3.5 w-3.5 ${isObserved ? 'text-blue-500' : 'text-amber-500'}`} />
              <span className={isObserved ? 'text-blue-600 dark:text-blue-400 font-semibold' : 'text-amber-600 dark:text-amber-400 font-semibold'}>
                {isObserved ? 'OBSERVED LINK' : 'INFERRED LINK (VERIFY)'}
              </span>
              <span className="text-neutral-400">·</span>
              <span className="text-neutral-500 dark:text-[#8693ab]">
                Confidence {selectedEdge.confidenceScore}%
              </span>
            </div>
            <h3 className="font-mono text-sm font-semibold text-neutral-900 dark:text-white flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => onSelectNode(selectedEdge.sourceId)}
                className="hover:text-blue-500 hover:underline"
              >
                {selectedEdge.sourceService}
              </button>
              <ArrowRight className="h-3.5 w-3.5 text-neutral-400 shrink-0" />
              <button
                type="button"
                onClick={() => onSelectNode(selectedEdge.targetId)}
                className="hover:text-blue-500 hover:underline"
              >
                {selectedEdge.targetService}
              </button>
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dependency details"
            className="rounded p-1 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="text-xs text-neutral-600 dark:text-[#b4bfd3] leading-relaxed">
          {selectedEdge.summary}
        </p>

        <div className="rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] p-3 space-y-1.5 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="text-neutral-500 dark:text-[#8693ab]">Primary signal</span>
            <span className="font-mono text-[11px] text-neutral-900 dark:text-white">
              {SIGNAL_LABEL[selectedEdge.primarySignal]}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-neutral-500 dark:text-[#8693ab]">Supporting events</span>
            <span className="font-mono text-[11px] tabular-nums text-neutral-900 dark:text-white">
              {selectedEdge.eventCount} ({selectedEdge.sharedTraceCount} trace{selectedEdge.sharedTraceCount === 1 ? '' : 's'})
            </span>
          </div>
          <p className="pt-1.5 border-t border-[#e3e7ed] dark:border-[#1e2430] text-[11px] text-neutral-600 dark:text-[#94a0b8]">
            {failureNote}
          </p>
        </div>

        <div className="space-y-2">
          <h4 className="text-[11px] font-semibold uppercase tracking-wider text-neutral-500 dark:text-[#7a869e]">
            Supporting log evidence ({selectedEdge.evidence.length})
          </h4>
          <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
            {selectedEdge.evidence.map((ev, idx) => (
              <div
                key={`${ev.signalKind}-${ev.lineNumber}-${idx}`}
                className="rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] p-2.5 space-y-1.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono">
                  <span
                    className={
                      ev.relationshipType === 'observed'
                        ? 'text-blue-600 dark:text-blue-400 font-semibold'
                        : 'text-amber-600 dark:text-amber-400 font-semibold'
                    }
                  >
                    {ev.relationshipType.toUpperCase()} · {ev.signalKind}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => onInspectLine(ev.lineNumber)}
                      className="text-blue-600 dark:text-blue-400 hover:underline"
                    >
                      L{ev.lineNumber}
                    </button>
                    {ev.targetLineNumber && (
                      <button
                        type="button"
                        onClick={() => onInspectLine(ev.targetLineNumber!)}
                        className="text-blue-600 dark:text-blue-400 hover:underline"
                      >
                        L{ev.targetLineNumber}
                      </button>
                    )}
                  </div>
                </div>
                <p className="font-mono text-[11px] text-neutral-800 dark:text-[#e6eaf2] break-words">
                  {ev.excerpt}
                </p>
                <p className="text-[11px] text-neutral-500 dark:text-[#8693ab]">
                  {ev.rationale}
                </p>
              </div>
            ))}
          </div>
        </div>
      </aside>
    );
  }

  if (!selectedNode) {
    return (
      <aside className="rounded-lg border border-dashed border-[#cfd6e1] dark:border-[#2a3140] bg-[#f9fafb] dark:bg-[#0d1016] p-5 text-center space-y-2">
        <Server className="h-5 w-5 mx-auto text-neutral-400 dark:text-[#64748b]" />
        <p className="text-xs font-medium text-neutral-800 dark:text-[#d5dce8]">
          Select a service or dependency link
        </p>
        <p className="text-[11px] text-neutral-500 dark:text-[#8693ab] leading-relaxed">
          Click any node in the graph to inspect its incident summary, upstream/downstream links, and source log lines—or click any arrow to inspect observed vs inferred evidence.
        </p>
      </aside>
    );
  }

  const roleInfo = ROLE_META[selectedNode.propagationRole];
  const firstErrorEntry = findEntryByLine(selectedNode.firstErrorLine);
  const outgoingEdges = allEdges.filter((e) => e.sourceId === selectedNode.id);
  const incomingEdges = allEdges.filter((e) => e.targetId === selectedNode.id);
  const isExternal = selectedNode.nodeKind === 'external';

  const statusTone =
    selectedNode.status === 'Critical'
      ? 'text-red-600 dark:text-red-400'
      : selectedNode.status === 'Degraded'
        ? 'text-orange-600 dark:text-orange-400'
        : selectedNode.status === 'Warning'
          ? 'text-amber-600 dark:text-amber-400'
          : 'text-emerald-600 dark:text-emerald-400';

  const getNodeById = (id: string) => allNodes.find((n) => n.id === id);

  return (
    <aside
      aria-label={`Details for ${selectedNode.name}`}
      className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 space-y-4"
    >
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
            {isExternal ? (
              <Database className="h-3.5 w-3.5 text-neutral-500 dark:text-[#8693ab]" />
            ) : (
              <Server className="h-3.5 w-3.5 text-blue-500" />
            )}
            <span className={`font-semibold uppercase ${statusTone}`}>{selectedNode.status}</span>
            <span className="text-neutral-400">·</span>
            <span className="text-neutral-500 dark:text-[#8693ab]">
              {isExternal ? 'External dependency' : 'Observed service'}
            </span>
          </div>
          <h3 className="font-mono text-sm font-semibold text-neutral-900 dark:text-white break-all">
            {selectedNode.name}
          </h3>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close service details"
          className="rounded p-1 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {!isExternal && (
        <div className={`rounded border px-2.5 py-1.5 text-[11px] font-medium ${roleInfo.className}`}>
          {roleInfo.label}
        </div>
      )}

      <p className="text-xs text-neutral-600 dark:text-[#b4bfd3] leading-relaxed">
        {selectedNode.incidentSummary}
      </p>

      {/* Metrics grid */}
      <div className="grid grid-cols-3 gap-2 text-center">
        <div className="rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] p-2">
          <div className="font-mono text-sm font-semibold tabular-nums text-neutral-900 dark:text-white">
            {selectedNode.totalLogs}
          </div>
          <div className="text-[10px] text-neutral-500 dark:text-[#7a869e]">Logs</div>
        </div>
        <div className="rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] p-2">
          <div className="font-mono text-sm font-semibold tabular-nums text-orange-600 dark:text-orange-400">
            {selectedNode.errorCount + selectedNode.criticalCount}
          </div>
          <div className="text-[10px] text-neutral-500 dark:text-[#7a869e]">Err / Crit</div>
        </div>
        <div className="rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] p-2">
          <div className="font-mono text-sm font-semibold tabular-nums text-neutral-900 dark:text-white">
            {selectedNode.errorRate.toFixed(1)}%
          </div>
          <div className="text-[10px] text-neutral-500 dark:text-[#7a869e]">Error rate</div>
        </div>
      </div>

      {/* Quick Actions */}
      {!isExternal && (
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => onOpenExplorerForService(selectedNode.name, 'ALL')}
            className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2.5 py-1.5 text-[11px] font-medium text-neutral-800 dark:text-neutral-200 hover:border-blue-500"
          >
            View logs
          </button>
          {firstErrorEntry && (
            <>
              <button
                type="button"
                onClick={() => onInspectLine(firstErrorEntry.lineNumber)}
                className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2.5 py-1.5 font-mono text-[11px] text-blue-600 dark:text-blue-400 hover:border-blue-500"
              >
                First error L{firstErrorEntry.lineNumber}
              </button>
              <CopyButton
                text={firstErrorEntry.raw}
                label="Copy error"
                successMessage={`Copied first error for ${selectedNode.name}`}
                onNotify={onNotify}
              />
              <button
                type="button"
                onClick={() => onAskAiAboutEvent(firstErrorEntry)}
                className="inline-flex items-center gap-1 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2.5 py-1.5 text-[11px] font-medium text-neutral-800 dark:text-neutral-200 hover:border-blue-500 hover:text-blue-500"
              >
                <MessageSquare className="h-3 w-3" />
                Ask AI
              </button>
            </>
          )}
        </div>
      )}

      {/* Upstream dependencies */}
      <div className="space-y-1.5">
        <h4 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-neutral-500 dark:text-[#7a869e]">
          <ArrowUpRight className="h-3.5 w-3.5" />
          Depends on (upstream) ({outgoingEdges.length})
        </h4>
        {outgoingEdges.length === 0 ? (
          <p className="text-[11px] text-neutral-500 dark:text-[#7a869e]">
            No upstream dependencies observed or inferred from these logs.
          </p>
        ) : (
          <div className="space-y-1.5">
            {outgoingEdges.map((edge) => {
              const target = getNodeById(edge.targetId);
              return (
                <div
                  key={edge.id}
                  className="flex items-center justify-between gap-2 rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] px-2.5 py-1.5 text-[11px]"
                >
                  <button
                    type="button"
                    onClick={() => onSelectNode(edge.targetId)}
                    className="font-mono font-medium text-neutral-900 dark:text-white hover:text-blue-500 truncate"
                  >
                    {edge.targetService}
                  </button>
                  <button
                    type="button"
                    onClick={() => onSelectEdge(edge.id)}
                    className={`shrink-0 font-mono text-[10px] hover:underline ${
                      edge.relationshipType === 'observed'
                        ? 'text-blue-600 dark:text-blue-400'
                        : 'text-amber-600 dark:text-amber-400'
                    }`}
                  >
                    {edge.relationshipType} · {target?.status ?? 'Unknown'}
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Downstream dependents */}
      <div className="space-y-1.5">
        <h4 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-neutral-500 dark:text-[#7a869e]">
          <ArrowDownLeft className="h-3.5 w-3.5" />
          Used by (downstream) ({incomingEdges.length})
        </h4>
        {incomingEdges.length === 0 ? (
          <p className="text-[11px] text-neutral-500 dark:text-[#7a869e]">
            No downstream callers identified in these logs.
          </p>
        ) : (
          <div className="space-y-1.5">
            {incomingEdges.map((edge) => {
              const caller = getNodeById(edge.sourceId);
              return (
                <div
                  key={edge.id}
                  className="flex items-center justify-between gap-2 rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] px-2.5 py-1.5 text-[11px]"
                >
                  <button
                    type="button"
                    onClick={() => onSelectNode(edge.sourceId)}
                    className="font-mono font-medium text-neutral-900 dark:text-white hover:text-blue-500 truncate"
                  >
                    {edge.sourceService}
                  </button>
                  <button
                    type="button"
                    onClick={() => onSelectEdge(edge.id)}
                    className={`shrink-0 font-mono text-[10px] hover:underline ${
                      edge.relationshipType === 'observed'
                        ? 'text-blue-600 dark:text-blue-400'
                        : 'text-amber-600 dark:text-amber-400'
                    }`}
                  >
                    {edge.relationshipType} · {caller?.status ?? 'Unknown'}
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Top error templates */}
      {selectedNode.topErrorTemplates.length > 0 && (
        <div className="space-y-1.5 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-3">
          <h4 className="text-[11px] font-semibold uppercase tracking-wider text-neutral-500 dark:text-[#7a869e]">
            Top failure patterns
          </h4>
          <div className="space-y-1.5">
            {selectedNode.topErrorTemplates.slice(0, 4).map((tpl, idx) => (
              <div
                key={idx}
                className="rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] p-2 space-y-1"
              >
                <div className="flex items-center justify-between gap-2 font-mono text-[10px]">
                  <span className={SEVERITY_META[tpl.level].textClass}>{tpl.level}</span>
                  <div className="flex items-center gap-2">
                    <span className="tabular-nums text-neutral-500">{tpl.count}x</span>
                    <button
                      type="button"
                      onClick={() => onInspectLine(tpl.sampleLine)}
                      className="text-blue-600 dark:text-blue-400 hover:underline"
                    >
                      L{tpl.sampleLine}
                    </button>
                  </div>
                </div>
                <p className="font-mono text-[11px] text-neutral-800 dark:text-[#d5dce8] break-words">
                  {tpl.sampleMessage}
                </p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Metadata footer */}
      {(selectedNode.errorCodes.length > 0 || selectedNode.traceIds.length > 0) && (
        <div className="space-y-1.5 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-3 text-[11px]">
          {selectedNode.errorCodes.length > 0 && (
            <p className="font-mono text-neutral-600 dark:text-[#94a0b8] break-words">
              <span className="text-neutral-500 dark:text-[#7a869e]">Error codes: </span>
              {selectedNode.errorCodes.join(', ')}
            </p>
          )}
          {selectedNode.traceIds.length > 0 && (
            <p className="font-mono text-neutral-600 dark:text-[#94a0b8] break-words">
              <span className="text-neutral-500 dark:text-[#7a869e]">Traces: </span>
              {selectedNode.traceIds.slice(0, 5).join(', ')}
              {selectedNode.traceIds.length > 5 ? ` (+${selectedNode.traceIds.length - 5} more)` : ''}
            </p>
          )}
        </div>
      )}
    </aside>
  );
}
