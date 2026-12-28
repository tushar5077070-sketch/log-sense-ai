import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Database,
  Eye,
  Info,
  Maximize2,
  Server,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type {
  ServiceDependencyEdge,
  ServiceDependencyMap,
  ServiceDependencyNode,
  ServicePropagationRole,
} from '../types/logsense';

interface ServiceDependencyGraphProps {
  map: ServiceDependencyMap;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  onSelectNode: (nodeId: string) => void;
  onSelectEdge: (edgeId: string) => void;
  edgeFilter: 'all' | 'observed' | 'inferred';
  onChangeEdgeFilter: (filter: 'all' | 'observed' | 'inferred') => void;
}

const NODE_W = 204;
const NODE_H = 88;
const COL_GAP = 112;
const ROW_GAP = 34;
const PAD_X = 36;
const PAD_Y = 36;

const ROLE_LABEL: Record<ServicePropagationRole, string> = {
  'likely-origin': 'Potential origin',
  propagator: 'Propagator',
  'impacted-downstream': 'Downstream impact',
  'isolated-failure': 'Isolated failure',
  healthy: 'Healthy',
};

function nodeBorderStroke(
  node: ServiceDependencyNode,
  isSelected: boolean,
  isNeighbor: boolean
): string {
  if (isSelected) return '#3b82f6';
  if (node.status === 'Critical') return '#ef4444';
  if (node.status === 'Degraded') return '#f97316';
  if (node.status === 'Warning') return '#f59e0b';
  if (isNeighbor) return '#60a5fa';
  return node.nodeKind === 'external' ? '#475569' : '#334155';
}

function statusDotColor(status: ServiceDependencyNode['status']): string {
  if (status === 'Critical') return '#ef4444';
  if (status === 'Degraded') return '#f97316';
  if (status === 'Warning') return '#f59e0b';
  return '#10b981';
}

function truncateLabel(value: string, maxLen: number): string {
  return value.length > maxLen ? `${value.slice(0, maxLen - 1)}…` : value;
}

export function ServiceDependencyGraph({
  map,
  selectedNodeId,
  selectedEdgeId,
  onSelectNode,
  onSelectEdge,
  edgeFilter,
  onChangeEdgeFilter,
}: ServiceDependencyGraphProps) {
  const [zoom, setZoom] = useState(1);

  const visibleEdges = useMemo(
    () =>
      map.edges.filter((edge) => {
        if (edgeFilter === 'all') return true;
        return edge.relationshipType === edgeFilter;
      }),
    [map.edges, edgeFilter]
  );

  // Compute deterministic layered DAG coordinates left -> right
  const layout = useMemo(() => {
    const columns = new Map<number, ServiceDependencyNode[]>();
    for (const node of map.nodes) {
      const col = columns.get(node.layer) ?? [];
      col.push(node);
      columns.set(node.layer, col);
    }

    const sortedLayers = Array.from(columns.keys()).sort((a, b) => a - b);
    const maxRows = Math.max(1, ...Array.from(columns.values()).map((c) => c.length));
    const canvasH = Math.max(250, PAD_Y * 2 + maxRows * NODE_H + Math.max(0, maxRows - 1) * ROW_GAP);
    const canvasW = Math.max(
      520,
      PAD_X * 2 + sortedLayers.length * NODE_W + Math.max(0, sortedLayers.length - 1) * COL_GAP
    );

    const positions = new Map<string, { x: number; y: number }>();
    sortedLayers.forEach((layerKey, colIdx) => {
      const colNodes = columns.get(layerKey) ?? [];
      const colHeight = colNodes.length * NODE_H + Math.max(0, colNodes.length - 1) * ROW_GAP;
      const startY = Math.round((canvasH - colHeight) / 2);
      const x = PAD_X + colIdx * (NODE_W + COL_GAP);
      colNodes.forEach((node, rowIdx) => {
        positions.set(node.id, {
          x,
          y: startY + rowIdx * (NODE_H + ROW_GAP),
        });
      });
    });

    return { positions, width: canvasW, height: canvasH };
  }, [map.nodes]);

  const activeNodeNeighbors = useMemo(() => {
    const neighbors = new Set<string>();
    const activeEdgeIds = new Set<string>();
    if (selectedNodeId) {
      neighbors.add(selectedNodeId);
      for (const edge of visibleEdges) {
        if (edge.sourceId === selectedNodeId || edge.targetId === selectedNodeId) {
          neighbors.add(edge.sourceId);
          neighbors.add(edge.targetId);
          activeEdgeIds.add(edge.id);
        }
      }
    } else if (selectedEdgeId) {
      const edge = visibleEdges.find((e) => e.id === selectedEdgeId);
      if (edge) {
        neighbors.add(edge.sourceId);
        neighbors.add(edge.targetId);
        activeEdgeIds.add(edge.id);
      }
    }
    return { neighbors, activeEdgeIds };
  }, [selectedNodeId, selectedEdgeId, visibleEdges]);

  const hasSelection = Boolean(selectedNodeId || selectedEdgeId);

  if (map.nodes.length === 0) {
    return (
      <div className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] p-8 text-center text-xs text-neutral-500 dark:text-[#8693ab]">
        No services with identifiable metadata were found in this log file.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      {/* Toolbar & Legend */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-4 text-neutral-600 dark:text-[#94a0b8]">
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-6 bg-blue-500" />
            Observed dependency
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-6 border-t-2 border-dashed border-amber-500/80" />
            Inferred (verify)
          </span>
          <span className="inline-flex items-center gap-1.5 text-[11px]">
            <ArrowRight className="h-3.5 w-3.5 text-neutral-400" />
            Arrow reads: caller depends on target
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-0.5 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f1f3f6] dark:bg-[#0a0c10] p-0.5">
            {(
              [
                { id: 'all', label: `All (${map.edges.length})` },
                { id: 'observed', label: `Observed (${map.summary.observedEdgeCount})` },
                { id: 'inferred', label: `Inferred (${map.summary.inferredEdgeCount})` },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                aria-pressed={edgeFilter === opt.id}
                onClick={() => onChangeEdgeFilter(opt.id)}
                className={`rounded px-2 py-1 text-[11px] font-medium transition-colors whitespace-nowrap ${
                  edgeFilter === opt.id
                    ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                    : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-neutral-100'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="flex items-center rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0a0c10]">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.65, Number((z - 0.15).toFixed(2))))}
              aria-label="Zoom out dependency graph"
              title="Zoom out"
              className="p-1.5 text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-white"
            >
              <ZoomOut className="h-3.5 w-3.5" />
            </button>
            <span className="w-10 text-center font-mono text-[10px] tabular-nums text-neutral-600 dark:text-[#94a0b8]">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(1.5, Number((z + 0.15).toFixed(2))))}
              aria-label="Zoom in dependency graph"
              title="Zoom in"
              className="p-1.5 text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-white"
            >
              <ZoomIn className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setZoom(1)}
              aria-label="Reset zoom"
              title="Reset zoom"
              className="border-l border-[#e3e7ed] dark:border-[#232936] p-1.5 text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-white"
            >
              <Maximize2 className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Interactive SVG Dependency Canvas */}
      <div className="overflow-auto rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] p-2">
        <svg
          role="img"
          aria-label={`Service dependency graph with ${map.nodes.length} nodes and ${visibleEdges.length} visible edges`}
          width={Math.round(layout.width * zoom)}
          height={Math.round(layout.height * zoom)}
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          className="block min-w-full select-none"
        >
          <defs>
            <marker
              id="dep-arrow-observed"
              viewBox="0 0 10 10"
              refX="8.5"
              refY="5"
              markerWidth="7"
              markerHeight="7"
              orient="auto-start-reverse"
            >
              <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#3b82f6" />
            </marker>
            <marker
              id="dep-arrow-observed-fail"
              viewBox="0 0 10 10"
              refX="8.5"
              refY="5"
              markerWidth="7"
              markerHeight="7"
              orient="auto-start-reverse"
            >
              <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#ef4444" />
            </marker>
            <marker
              id="dep-arrow-inferred"
              viewBox="0 0 10 10"
              refX="8.5"
              refY="5"
              markerWidth="7"
              markerHeight="7"
              orient="auto-start-reverse"
            >
              <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#d97706" />
            </marker>
            <pattern
              id="dep-grid"
              width="24"
              height="24"
              patternUnits="userSpaceOnUse"
            >
              <circle cx="1" cy="1" r="0.8" fill="rgba(148,163,184,0.16)" />
            </pattern>
          </defs>

          <rect width={layout.width} height={layout.height} fill="url(#dep-grid)" rx="6" />

          {/* Edges */}
          {visibleEdges.map((edge: ServiceDependencyEdge, idx) => {
            const srcPos = layout.positions.get(edge.sourceId);
            const dstPos = layout.positions.get(edge.targetId);
            if (!srcPos || !dstPos) return null;

            const isObserved = edge.relationshipType === 'observed';
            const isSelected = selectedEdgeId === edge.id;
            const isHighlighted = !hasSelection || activeNodeNeighbors.activeEdgeIds.has(edge.id);
            const hasFailFlow =
              edge.failureDirection === 'target-failed-first' ||
              edge.failureDirection === 'both-failing';

            const sameColumn = Math.abs(srcPos.x - dstPos.x) < 10;
            const goingRight = dstPos.x >= srcPos.x;

            let d = '';
            let labelX = 0;
            let labelY = 0;

            if (sameColumn) {
              // Curve gently around the right side of same-layer nodes
              const startX = srcPos.x + NODE_W;
              const startY = srcPos.y + NODE_H / 2;
              const endX = dstPos.x + NODE_W;
              const endY = dstPos.y + NODE_H / 2;
              const curveOffset = 52 + (idx % 2) * 14;
              d = `M ${startX} ${startY} C ${startX + curveOffset} ${startY}, ${endX + curveOffset} ${endY}, ${endX} ${endY}`;
              labelX = startX + curveOffset - 6;
              labelY = (startY + endY) / 2;
            } else if (goingRight) {
              const startX = srcPos.x + NODE_W;
              const startY = srcPos.y + NODE_H / 2;
              const endX = dstPos.x;
              const endY = dstPos.y + NODE_H / 2;
              const ctrl = Math.max(40, (endX - startX) * 0.48);
              d = `M ${startX} ${startY} C ${startX + ctrl} ${startY}, ${endX - ctrl} ${endY}, ${endX} ${endY}`;
              labelX = (startX + endX) / 2;
              labelY = (startY + endY) / 2 - 10;
            } else {
              // Reverse-layer edge arcs subtly below/above
              const startX = srcPos.x;
              const startY = srcPos.y + NODE_H / 2;
              const endX = dstPos.x + NODE_W;
              const endY = dstPos.y + NODE_H / 2;
              const arc = srcPos.y <= dstPos.y ? -38 : 38;
              d = `M ${startX} ${startY} Q ${(startX + endX) / 2} ${(startY + endY) / 2 + arc} ${endX} ${endY}`;
              labelX = (startX + endX) / 2;
              labelY = (startY + endY) / 2 + arc * 0.65;
            }

            const strokeColor = isSelected
              ? '#60a5fa'
              : isObserved
                ? hasFailFlow
                  ? '#ef4444'
                  : '#3b82f6'
                : '#d97706';
            const markerEnd = isObserved
              ? hasFailFlow
                ? 'url(#dep-arrow-observed-fail)'
                : 'url(#dep-arrow-observed)'
              : 'url(#dep-arrow-inferred)';

            return (
              <g
                key={edge.id}
                opacity={isHighlighted ? 1 : 0.2}
                className="cursor-pointer transition-opacity duration-150"
                onClick={() => onSelectEdge(edge.id)}
                role="button"
                tabIndex={0}
                aria-label={`${edge.sourceService} depends on ${edge.targetService} (${edge.relationshipType}: ${edge.label})`}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelectEdge(edge.id);
                  }
                }}
              >
                {/* Wider transparent hit target for easy click/hover */}
                <path d={d} fill="none" stroke="transparent" strokeWidth={14} />
                <path
                  d={d}
                  fill="none"
                  stroke={strokeColor}
                  strokeWidth={isSelected ? 2.6 : isObserved ? 2 : 1.75}
                  strokeDasharray={isObserved ? undefined : '6 5'}
                  markerEnd={markerEnd}
                />
                <g transform={`translate(${labelX}, ${labelY})`}>
                  <rect
                    x={-48}
                    y={-10}
                    width={96}
                    height={18}
                    rx={4}
                    fill="#10131a"
                    stroke={isSelected ? '#3b82f6' : isObserved ? '#1e3a5f' : '#78350f'}
                    strokeWidth={1}
                  />
                  <text
                    x={0}
                    y={2.5}
                    textAnchor="middle"
                    fill={isObserved ? '#93c5fd' : '#fbbf24'}
                    fontSize={9.5}
                    fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                    fontWeight={600}
                  >
                    {truncateLabel(edge.label, 16)}
                  </text>
                </g>
              </g>
            );
          })}

          {/* Nodes */}
          {map.nodes.map((node) => {
            const pos = layout.positions.get(node.id);
            if (!pos) return null;
            const isSelected = selectedNodeId === node.id;
            const isNeighbor = activeNodeNeighbors.neighbors.has(node.id);
            const isDimmed = hasSelection && !isNeighbor;
            const stroke = nodeBorderStroke(node, isSelected, isNeighbor);
            const isExternal = node.nodeKind === 'external';
            const totalFailures = node.errorCount + node.criticalCount;

            return (
              <g
                key={node.id}
                transform={`translate(${pos.x}, ${pos.y})`}
                opacity={isDimmed ? 0.28 : 1}
                className="cursor-pointer transition-opacity duration-150 focus:outline-none"
                onClick={() => onSelectNode(node.id)}
                role="button"
                tabIndex={0}
                aria-label={`${node.name} (${node.nodeKind}, ${node.status}, ${totalFailures} error/critical events)`}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelectNode(node.id);
                  }
                }}
              >
                <rect
                  width={NODE_W}
                  height={NODE_H}
                  rx={8}
                  fill={isSelected ? '#1a2232' : isExternal ? '#0d1118' : '#12161f'}
                  stroke={stroke}
                  strokeWidth={isSelected ? 2.2 : 1.4}
                  strokeDasharray={isExternal && !isSelected ? '5 3' : undefined}
                />

                {/* Top status strip */}
                <circle cx={14} cy={17} r={4} fill={statusDotColor(node.status)} />
                <text
                  x={24}
                  y={20.5}
                  fill={isExternal ? '#94a3b8' : '#cbd5e1'}
                  fontSize={9.5}
                  fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                >
                  {isExternal ? 'EXTERNAL TARGET' : node.status.toUpperCase()}
                </text>
                {node.propagationRole === 'likely-origin' && (
                  <g transform={`translate(${NODE_W - 60}, 8)`}>
                    <rect width={52} height={15} rx={3} fill="rgba(239,68,68,0.16)" stroke="#ef4444" strokeWidth={0.7} />
                    <text
                      x={26}
                      y={10.5}
                      textAnchor="middle"
                      fill="#fca5a5"
                      fontSize={8.5}
                      fontWeight={700}
                      fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                    >
                      ORIGIN?
                    </text>
                  </g>
                )}

                {/* Service Name */}
                <text
                  x={12}
                  y={42}
                  fill="#f8fafc"
                  fontSize={12}
                  fontWeight={600}
                  fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                >
                  {truncateLabel(node.name, 22)}
                </text>

                {/* Metrics line */}
                <text
                  x={12}
                  y={61}
                  fill="#94a3b8"
                  fontSize={9.8}
                  fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                >
                  {`${node.totalLogs} log${node.totalLogs === 1 ? '' : 's'} · ${totalFailures} fail (${node.errorRate}%)`}
                </text>

                {/* Role / Link counts */}
                <text
                  x={12}
                  y={77}
                  fill={node.propagationRole === 'healthy' ? '#64748b' : '#93c5fd'}
                  fontSize={9.2}
                  fontFamily="system-ui, -apple-system, sans-serif"
                >
                  {isExternal
                    ? `${node.downstreamDependents.length} dependent(s)`
                    : `${ROLE_LABEL[node.propagationRole]} · ${node.observedLinkCount} obs / ${node.inferredLinkCount} inf`}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Empty filtered edges note */}
      {map.edges.length > 0 && visibleEdges.length === 0 && (
        <div className="flex items-center gap-2 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0d1016] px-3 py-2 text-xs text-neutral-600 dark:text-[#94a0b8]">
          <Eye className="h-3.5 w-3.5 text-blue-500 shrink-0" />
          <span>
            No <strong>{edgeFilter}</strong> dependency edges found in this investigation. Switch filter to &ldquo;All&rdquo; to inspect detected links.
          </span>
        </div>
      )}

      {map.edges.length === 0 && map.nodes.length >= 2 && (
        <div className="flex items-start gap-2 rounded-md border border-blue-500/30 bg-blue-500/5 px-3 py-2.5 text-xs text-neutral-700 dark:text-[#b4bfd3]">
          <Info className="h-4 w-4 text-blue-500 shrink-0 mt-0.5" />
          <span>
            Multiple services were identified from log metadata, but no trace IDs, explicit call references, or tight failure correlations confirmed dependencies between them. Nodes are displayed independently — no links are invented from service names.
          </span>
        </div>
      )}

      {/* Honest Data Limitations & Disclaimer */}
      <div className="space-y-2">
        {map.limitations.length > 0 && (
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {map.limitations.map((lim) => (
              <div
                key={lim.id}
                className={`flex items-start gap-2 rounded-md border px-3 py-2 text-xs ${
                  lim.severity === 'high'
                    ? 'border-red-500/35 bg-red-500/5 text-red-700 dark:text-red-300'
                    : lim.severity === 'warning'
                      ? 'border-amber-500/35 bg-amber-500/5 text-amber-800 dark:text-amber-300'
                      : 'border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0d1016] text-neutral-600 dark:text-[#94a0b8]'
                }`}
              >
                {lim.severity === 'info' ? (
                  <Info className="h-3.5 w-3.5 shrink-0 mt-0.5 text-blue-500" />
                ) : (
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                )}
                <div className="min-w-0">
                  <p className="font-semibold">{lim.title}</p>
                  <p className="text-[11px] opacity-90 mt-0.5">{lim.detail}</p>
                </div>
              </div>
            ))}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-neutral-500 dark:text-[#7a869e] pt-1">
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <Server className="h-3 w-3" />
              {map.summary.observedServiceCount} internal service(s)
            </span>
            <span className="inline-flex items-center gap-1">
              <Database className="h-3 w-3" />
              {map.summary.externalDependencyCount} explicit external target(s)
            </span>
          </div>
          <span className="italic">{map.disclaimer}</span>
        </div>
      </div>
    </div>
  );
}
