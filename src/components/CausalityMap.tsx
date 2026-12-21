import { useState } from 'react';
import { ArrowDown, ArrowRight, GitBranch, Info } from 'lucide-react';
import type { CausalityGraph, CausalityNode, LogLevel } from '../types/logsense';

interface CausalityMapProps {
  graph?: CausalityGraph;
  onInspectLine: (lineNumber: number) => void;
}

function getSeverityStyles(level: LogLevel): {
  border: string;
  labelTone: string;
  dot: string;
} {
  if (level === 'CRITICAL' || level === 'FATAL') {
    return {
      border: 'border-red-500/50 dark:border-red-500/45',
      labelTone: 'text-red-600 dark:text-red-400',
      dot: 'bg-red-500',
    };
  }
  if (level === 'ERROR') {
    return {
      border: 'border-orange-500/50 dark:border-orange-500/45',
      labelTone: 'text-orange-600 dark:text-orange-400',
      dot: 'bg-orange-500',
    };
  }
  if (level === 'WARNING') {
    return {
      border: 'border-amber-500/50 dark:border-amber-500/45',
      labelTone: 'text-amber-600 dark:text-amber-400',
      dot: 'bg-amber-500',
    };
  }
  return {
    border: 'border-emerald-500/40',
    labelTone: 'text-emerald-600 dark:text-emerald-400',
    dot: 'bg-emerald-500',
  };
}

export function CausalityMap({ graph, onInspectLine }: CausalityMapProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(
    graph?.nodes[0]?.id ?? null
  );

  if (!graph || graph.nodes.length === 0) {
    return (
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] p-6 text-xs text-slate-600 dark:text-slate-400">
        No significant warning or error transitions available to build a causality map.
      </div>
    );
  }

  const selectedNode: CausalityNode =
    graph.nodes.find((n) => n.id === selectedNodeId) ?? graph.nodes[0];

  const incomingEdge = graph.edges.find((e) => e.targetId === selectedNode.id);
  const outgoingEdge = graph.edges.find((e) => e.sourceId === selectedNode.id);

  return (
    <div className="space-y-5">
      {/* Legend & Non-Causation Guardrail */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-600 dark:text-slate-400">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-5 bg-blue-500" />
            Observed Sequence / Trace
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-5 border-t-2 border-dashed border-purple-500" />
            Inferred Dependency
          </span>
        </div>
        <span className="inline-flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
          <Info className="h-3.5 w-3.5 shrink-0 text-blue-500" />
          <span>Click any node to inspect supporting log evidence</span>
        </span>
      </div>

      {/* Interactive Horizontal/Flow Causality Graph */}
      <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] p-5">
        <div className="flex flex-col lg:flex-row lg:items-stretch gap-3 min-w-fit">
          {graph.nodes.map((node, index) => {
            const styles = getSeverityStyles(node.level);
            const isSelected = node.id === selectedNode.id;
            const edgeAfter = graph.edges.find((e) => e.sourceId === node.id);

            return (
              <div key={node.id} className="flex flex-col lg:flex-row items-center gap-2.5">
                <button
                  type="button"
                  onClick={() => setSelectedNodeId(node.id)}
                  className={`w-full lg:w-52 text-left rounded-xl border p-3.5 transition-all ${
                    isSelected
                      ? 'border-blue-500 ring-2 ring-blue-500/25 bg-white dark:bg-[#131d33]'
                      : `${styles.border} bg-white dark:bg-[#0f1624] hover:border-blue-400 dark:hover:border-slate-600`
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className={`font-semibold ${styles.labelTone}`}>
                      {node.level}
                    </span>
                    <span className="tabular-nums text-slate-500 dark:text-slate-400">
                      {node.occurrenceCount}x
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100 line-clamp-2">
                    {node.title}
                  </p>
                  <div className="mt-2 flex items-center justify-between gap-2 font-mono text-[10px] text-slate-500 dark:text-slate-400">
                    <span className="truncate">{node.service}</span>
                    <span className="tabular-nums shrink-0">
                      L{node.lineNumbers[0]}
                    </span>
                  </div>
                </button>

                {index < graph.nodes.length - 1 && edgeAfter && (
                  <div className="flex flex-col items-center justify-center px-1 text-center shrink-0">
                    <div
                      className={`flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10px] ${
                        edgeAfter.relationshipType === 'observed'
                          ? 'text-blue-600 dark:text-blue-400'
                          : 'text-purple-600 dark:text-purple-300'
                      }`}
                    >
                      <span className="whitespace-nowrap">{edgeAfter.label}</span>
                    </div>
                    <div className="hidden lg:flex items-center">
                      <span
                        className={`w-6 ${
                          edgeAfter.relationshipType === 'observed'
                            ? 'border-t-2 border-blue-500'
                            : 'border-t-2 border-dashed border-purple-500'
                        }`}
                      />
                      <ArrowRight
                        className={`h-3.5 w-3.5 -ml-1 ${
                          edgeAfter.relationshipType === 'observed'
                            ? 'text-blue-500'
                            : 'text-purple-500'
                        }`}
                      />
                    </div>
                    <ArrowDown
                      className={`h-4 w-4 lg:hidden ${
                        edgeAfter.relationshipType === 'observed'
                          ? 'text-blue-500'
                          : 'text-purple-500'
                      }`}
                    />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Selected Node Evidence Inspector */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b111d] p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
              <GitBranch className="h-3.5 w-3.5 text-blue-500" />
              <span className="font-semibold text-slate-900 dark:text-white">
                {selectedNode.service}
              </span>
              <span className="text-slate-400">·</span>
              <span className={getSeverityStyles(selectedNode.level).labelTone}>
                {selectedNode.level}
              </span>
              <span className="text-slate-400">·</span>
              <span className="tabular-nums text-slate-500 dark:text-slate-400">
                {selectedNode.timestamp ?? 'No timestamp'}
              </span>
            </div>
            <p className="font-mono text-xs text-slate-700 dark:text-slate-200 break-words">
              {selectedNode.evidenceExcerpt}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
            {selectedNode.lineNumbers.slice(0, 4).map((line) => (
              <button
                key={line}
                type="button"
                onClick={() => onInspectLine(line)}
                className="rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-blue-600 dark:text-blue-400 hover:border-blue-500"
              >
                Inspect L{line}
              </button>
            ))}
          </div>
        </div>

        {(incomingEdge || outgoingEdge) && (
          <div className="grid grid-cols-1 gap-2 border-t border-slate-200 dark:border-slate-800 pt-3 md:grid-cols-2 text-xs">
            {incomingEdge && (
              <div className="rounded-lg bg-slate-50 dark:bg-[#0f1624] px-3 py-2 border border-slate-200 dark:border-slate-800/80">
                <span className="font-semibold text-slate-700 dark:text-slate-300">
                  Preceded by ({incomingEdge.relationshipType}):{' '}
                </span>
                <span className="text-slate-600 dark:text-slate-400">
                  {incomingEdge.rationale}
                </span>
              </div>
            )}
            {outgoingEdge && (
              <div className="rounded-lg bg-slate-50 dark:bg-[#0f1624] px-3 py-2 border border-slate-200 dark:border-slate-800/80">
                <span className="font-semibold text-slate-700 dark:text-slate-300">
                  Followed by ({outgoingEdge.relationshipType}):{' '}
                </span>
                <span className="text-slate-600 dark:text-slate-400">
                  {outgoingEdge.rationale}
                </span>
              </div>
            )}
          </div>
        )}

        <p className="text-[11px] text-slate-500 dark:text-slate-400 border-t border-slate-200 dark:border-slate-800/70 pt-2">
          {graph.disclaimer}
        </p>
      </div>
    </div>
  );
}
