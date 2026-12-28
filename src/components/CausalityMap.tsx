import { useEffect, useState } from 'react';
import { ArrowDown, ArrowRight, GitBranch, Info } from 'lucide-react';
import type { CausalityGraph, CausalityNode } from '../types/logsense';
import { SEVERITY_META } from './ui/DesignSystem';

interface CausalityMapProps {
  graph?: CausalityGraph;
  onInspectLine: (lineNumber: number) => void;
}

export function CausalityMap({ graph, onInspectLine }: CausalityMapProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(
    graph?.nodes[0]?.id ?? null
  );

  // Reset selection when switching to a different investigation graph
  useEffect(() => {
    setSelectedNodeId(graph?.nodes[0]?.id ?? null);
  }, [graph]);

  if (!graph || graph.nodes.length === 0) {
    return (
      <div className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] p-6 text-xs text-neutral-600 dark:text-[#94a0b8]">
        No significant warning or error transitions available to build a causality map.
      </div>
    );
  }

  const selectedNode: CausalityNode =
    graph.nodes.find((n) => n.id === selectedNodeId) ?? graph.nodes[0];

  const incomingEdge = graph.edges.find((e) => e.targetId === selectedNode.id);
  const outgoingEdge = graph.edges.find((e) => e.sourceId === selectedNode.id);
  const selectedMeta = SEVERITY_META[selectedNode.level] ?? SEVERITY_META.UNKNOWN;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-neutral-600 dark:text-[#94a0b8]">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-5 bg-blue-500" />
            Observed sequence / trace
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-5 border-t-2 border-dashed border-neutral-500 dark:border-[#7a869e]" />
            Inferred dependency
          </span>
        </div>
        <span className="inline-flex items-center gap-1.5 text-[11px] text-neutral-500 dark:text-[#8693ab]">
          <Info className="h-3.5 w-3.5 shrink-0 text-blue-500" />
          <span>Select a node to inspect supporting evidence</span>
        </span>
      </div>

      <div className="overflow-x-auto rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] p-4">
        <div className="flex flex-col lg:flex-row lg:items-stretch gap-2.5 min-w-fit">
          {graph.nodes.map((node, index) => {
            const meta = SEVERITY_META[node.level] ?? SEVERITY_META.UNKNOWN;
            const isSelected = node.id === selectedNode.id;
            const edgeAfter = graph.edges.find((e) => e.sourceId === node.id);

            return (
              <div key={node.id} className="flex flex-col lg:flex-row items-center gap-2">
                <button
                  type="button"
                  onClick={() => setSelectedNodeId(node.id)}
                  aria-pressed={isSelected}
                  className={`w-full lg:w-52 text-left rounded-lg border p-3.5 transition-colors duration-150 ${
                    isSelected
                      ? 'border-blue-500 ring-1 ring-blue-500 bg-white dark:bg-[#1c212c]'
                      : `${meta.borderClass} bg-white dark:bg-[#161a23] hover:border-blue-400`
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className={`font-semibold ${meta.textClass}`}>{node.level}</span>
                    <span className="tabular-nums text-neutral-500 dark:text-[#8693ab]">
                      {node.occurrenceCount}x
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs font-semibold text-neutral-900 dark:text-[#e6eaf2] line-clamp-2">
                    {node.title}
                  </p>
                  <div className="mt-2 flex items-center justify-between gap-2 font-mono text-[10px] text-neutral-500 dark:text-[#7a869e]">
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
                          : 'text-neutral-500 dark:text-[#8693ab]'
                      }`}
                    >
                      {edgeAfter.label}
                    </span>
                    <div className="hidden lg:flex items-center">
                      <span
                        className={`w-6 ${
                          edgeAfter.relationshipType === 'observed'
                            ? 'border-t-2 border-blue-500'
                            : 'border-t-2 border-dashed border-neutral-500 dark:border-[#7a869e]'
                        }`}
                      />
                      <ArrowRight
                        className={`h-3.5 w-3.5 -ml-1 ${
                          edgeAfter.relationshipType === 'observed'
                            ? 'text-blue-500'
                            : 'text-neutral-500 dark:text-[#7a869e]'
                        }`}
                      />
                    </div>
                    <ArrowDown
                      className={`h-4 w-4 lg:hidden ${
                        edgeAfter.relationshipType === 'observed'
                          ? 'text-blue-500'
                          : 'text-neutral-500 dark:text-[#7a869e]'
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
      <div className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0a0c10] p-4 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1 min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
              <GitBranch className="h-3.5 w-3.5 text-blue-500" />
              <span className="font-semibold text-neutral-900 dark:text-white">
                {selectedNode.service}
              </span>
              <span className="text-neutral-400 dark:text-[#2f3747]">·</span>
              <span className={selectedMeta.textClass}>{selectedNode.level}</span>
              <span className="text-neutral-400 dark:text-[#2f3747]">·</span>
              <span className="tabular-nums text-neutral-500 dark:text-[#8693ab]">
                {selectedNode.timestamp ?? 'No timestamp'}
              </span>
            </div>
            <p className="font-mono text-xs text-neutral-800 dark:text-[#e6eaf2] break-words">
              {selectedNode.evidenceExcerpt}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
            {selectedNode.lineNumbers.slice(0, 4).map((line) => (
              <button
                key={line}
                type="button"
                onClick={() => onInspectLine(line)}
                className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-2.5 py-1 font-mono text-[11px] text-blue-600 dark:text-blue-400 transition-colors hover:border-blue-500"
              >
                Inspect L{line}
              </button>
            ))}
          </div>
        </div>

        {(incomingEdge || outgoingEdge) && (
          <div className="grid grid-cols-1 gap-2 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-3 md:grid-cols-2 text-xs">
            {incomingEdge && (
              <p className="text-neutral-600 dark:text-[#94a0b8]">
                <span className="font-semibold text-neutral-900 dark:text-[#e6eaf2]">
                  Preceded by ({incomingEdge.relationshipType}):{' '}
                </span>
                {incomingEdge.rationale}
              </p>
            )}
            {outgoingEdge && (
              <p className="text-neutral-600 dark:text-[#94a0b8]">
                <span className="font-semibold text-neutral-900 dark:text-[#e6eaf2]">
                  Followed by ({outgoingEdge.relationshipType}):{' '}
                </span>
                {outgoingEdge.rationale}
              </p>
            )}
          </div>
        )}

        <p className="text-[11px] text-neutral-500 dark:text-[#7a869e] border-t border-[#e3e7ed] dark:border-[#1e2430] pt-2">
          {graph.disclaimer}
        </p>
      </div>
    </div>
  );
}
