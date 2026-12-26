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
} {
  if (level === 'CRITICAL' || level === 'FATAL') {
    return {
      border: 'border-red-500/45',
      labelTone: 'text-red-600 dark:text-red-400',
    };
  }
  if (level === 'ERROR') {
    return {
      border: 'border-orange-500/45',
      labelTone: 'text-orange-600 dark:text-orange-400',
    };
  }
  if (level === 'WARNING') {
    return {
      border: 'border-amber-500/45',
      labelTone: 'text-amber-600 dark:text-amber-400',
    };
  }
  return {
    border: 'border-emerald-500/40',
    labelTone: 'text-emerald-600 dark:text-emerald-400',
  };
}

export function CausalityMap({ graph, onInspectLine }: CausalityMapProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(
    graph?.nodes[0]?.id ?? null
  );

  if (!graph || graph.nodes.length === 0) {
    return (
      <div className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#0f1115] p-6 text-xs text-neutral-600 dark:text-neutral-400">
        No significant warning or error transitions available to build a causality map.
      </div>
    );
  }

  const selectedNode: CausalityNode =
    graph.nodes.find((n) => n.id === selectedNodeId) ?? graph.nodes[0];

  const incomingEdge = graph.edges.find((e) => e.targetId === selectedNode.id);
  const outgoingEdge = graph.edges.find((e) => e.sourceId === selectedNode.id);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-neutral-600 dark:text-neutral-400">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-5 bg-blue-500" />
            Observed sequence / trace
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-5 border-t-2 border-dashed border-neutral-500 dark:border-neutral-400" />
            Inferred dependency
          </span>
        </div>
        <span className="inline-flex items-center gap-1.5 text-[11px] text-neutral-500 dark:text-neutral-400">
          <Info className="h-3.5 w-3.5 shrink-0 text-blue-500" />
          <span>Select a node to inspect supporting evidence</span>
        </span>
      </div>

      <div className="overflow-x-auto rounded-lg border border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#0f1115] p-4">
        <div className="flex flex-col lg:flex-row lg:items-stretch gap-2.5 min-w-fit">
          {graph.nodes.map((node, index) => {
            const styles = getSeverityStyles(node.level);
            const isSelected = node.id === selectedNode.id;
            const edgeAfter = graph.edges.find((e) => e.sourceId === node.id);

            return (
              <div key={node.id} className="flex flex-col lg:flex-row items-center gap-2">
                <button
                  type="button"
                  onClick={() => setSelectedNodeId(node.id)}
                  aria-pressed={isSelected}
                  className={`w-full lg:w-52 text-left rounded-lg border p-3.5 transition-colors ${
                    isSelected
                      ? 'border-blue-500 ring-1 ring-blue-500 bg-white dark:bg-[#1b212d]'
                      : `${styles.border} bg-white dark:bg-[#161920] hover:border-blue-400`
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className={`font-semibold ${styles.labelTone}`}>{node.level}</span>
                    <span className="tabular-nums text-neutral-500 dark:text-neutral-400">
                      {node.occurrenceCount}x
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs font-semibold text-neutral-900 dark:text-neutral-100 line-clamp-2">
                    {node.title}
                  </p>
                  <div className="mt-2 flex items-center justify-between gap-2 font-mono text-[10px] text-neutral-500 dark:text-neutral-400">
                    <span className="truncate">{node.service}</span>
                    <span className="tabular-nums shrink-0">L{node.lineNumbers[0]}</span>
                  </div>
                </button>

                {index < graph.nodes.length - 1 && edgeAfter && (
                  <div className="flex flex-col items-center justify-center px-1 text-center shrink-0">
                    <span
                      className={`font-mono text-[10px] whitespace-nowrap ${
                        edgeAfter.relationshipType === 'observed'
                          ? 'text-blue-600 dark:text-blue-400'
                          : 'text-neutral-500 dark:text-neutral-400'
                      }`}
                    >
                      {edgeAfter.label}
                    </span>
                    <div className="hidden lg:flex items-center">
                      <span
                        className={`w-6 ${
                          edgeAfter.relationshipType === 'observed'
                            ? 'border-t-2 border-blue-500'
                            : 'border-t-2 border-dashed border-neutral-500'
                        }`}
                      />
                      <ArrowRight
                        className={`h-3.5 w-3.5 -ml-1 ${
                          edgeAfter.relationshipType === 'observed'
                            ? 'text-blue-500'
                            : 'text-neutral-500'
                        }`}
                      />
                    </div>
                    <ArrowDown
                      className={`h-4 w-4 lg:hidden ${
                        edgeAfter.relationshipType === 'observed'
                          ? 'text-blue-500'
                          : 'text-neutral-500'
                      }`}
                    />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Selected Node Evidence */}
      <div className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#0f1115] p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1 min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
              <GitBranch className="h-3.5 w-3.5 text-blue-500" />
              <span className="font-semibold text-neutral-900 dark:text-white">
                {selectedNode.service}
              </span>
              <span className="text-neutral-400">·</span>
              <span className={getSeverityStyles(selectedNode.level).labelTone}>
                {selectedNode.level}
              </span>
              <span className="text-neutral-400">·</span>
              <span className="tabular-nums text-neutral-500 dark:text-neutral-400">
                {selectedNode.timestamp ?? 'No timestamp'}
              </span>
            </div>
            <p className="font-mono text-xs text-neutral-700 dark:text-neutral-200 break-words">
              {selectedNode.evidenceExcerpt}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
            {selectedNode.lineNumbers.slice(0, 4).map((line) => (
              <button
                key={line}
                type="button"
                onClick={() => onInspectLine(line)}
                className="rounded border border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#1b1f27] px-2.5 py-1 font-mono text-[11px] text-blue-600 dark:text-blue-400 hover:border-blue-500"
              >
                Inspect L{line}
              </button>
            ))}
          </div>
        </div>

        {(incomingEdge || outgoingEdge) && (
          <div className="grid grid-cols-1 gap-2 border-t border-neutral-200 dark:border-[#222732] pt-3 md:grid-cols-2 text-xs">
            {incomingEdge && (
              <p className="text-neutral-600 dark:text-neutral-400">
                <span className="font-semibold text-neutral-800 dark:text-neutral-200">
                  Preceded by ({incomingEdge.relationshipType}):{' '}
                </span>
                {incomingEdge.rationale}
              </p>
            )}
            {outgoingEdge && (
              <p className="text-neutral-600 dark:text-neutral-400">
                <span className="font-semibold text-neutral-800 dark:text-neutral-200">
                  Followed by ({outgoingEdge.relationshipType}):{' '}
                </span>
                {outgoingEdge.rationale}
              </p>
            )}
          </div>
        )}

        <p className="text-[11px] text-neutral-500 dark:text-neutral-400 border-t border-neutral-200 dark:border-[#222732] pt-2">
          {graph.disclaimer}
        </p>
      </div>
    </div>
  );
}
