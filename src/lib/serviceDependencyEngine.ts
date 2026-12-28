import type {
  CrossServiceCorrelationEvent,
  LogLevel,
  ParsedLogEntry,
  ServiceDependencyEdge,
  ServiceDependencyEvidence,
  ServiceDependencyLimitation,
  ServiceDependencyMap,
  ServiceDependencyNode,
  ServiceDependencySignalKind,
  ServiceHealthStatus,
  ServicePropagationPath,
  ServicePropagationRole,
  ServicePropagationStep,
} from '../types/logsense.ts';

const LEVEL_RANK: Record<LogLevel, number> = {
  FATAL: 6,
  CRITICAL: 5,
  ERROR: 4,
  WARNING: 3,
  INFO: 2,
  DEBUG: 1,
  UNKNOWN: 0,
};

const MAX_EVIDENCE_PER_EDGE = 12;
const MAX_CORRELATED_EVENTS = 24;
const MAX_PROPAGATION_PATHS = 8;
const TEMPORAL_CORRELATION_WINDOW_MS = 30_000;
const ERROR_CODE_WINDOW_MS = 90_000;

const DISCLAIMER =
  'Dependencies are built exclusively from parsed log metadata, explicit call/dependency references, shared trace IDs, and temporal correlations. Observed links reflect direct log evidence; inferred links reflect statistical or timing overlap and do not prove causation. No dependency is ever invented from service names alone.';

const OUTBOUND_META_KEYS = new Set([
  'upstream',
  'downstream',
  'target',
  'target_service',
  'targetservice',
  'callee',
  'dependency',
  'peer',
  'peer_service',
  'destination',
  'destination_service',
  'remote_service',
  'backend',
]);

const INBOUND_META_KEYS = new Set([
  'caller',
  'caller_service',
  'source_service',
  'sourceservice',
  'client_service',
  'origin_service',
]);

const IGNORE_SERVICE_VALUES = new Set([
  '',
  'unknown',
  'null',
  'undefined',
  'none',
  'n/a',
  '-',
  'localhost',
]);

function normalizeId(name: string): string {
  return name.trim().toLowerCase();
}

function isFailureLevel(level: LogLevel): boolean {
  return level === 'ERROR' || level === 'CRITICAL' || level === 'FATAL';
}

function isProblemLevel(level: LogLevel): boolean {
  return level === 'WARNING' || isFailureLevel(level);
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function computeStatus(
  criticalCount: number,
  errorCount: number,
  warningCount: number,
  errorRate: number
): ServiceHealthStatus {
  if (criticalCount > 0 || errorRate >= 40) return 'Critical';
  if (errorCount > 0) return 'Degraded';
  if (warningCount > 0) return 'Warning';
  return 'Healthy';
}

function formatMsShort(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return 'n/a';
  const abs = Math.abs(ms);
  if (abs < 1000) return `${Math.round(abs)}ms`;
  if (abs < 60_000) return `${(abs / 1000).toFixed(1)}s`;
  return `${(abs / 60_000).toFixed(1)}m`;
}

function toTimestampUtc(entry: ParsedLogEntry): string | null {
  if (entry.timestampMs !== null && Number.isFinite(entry.timestampMs)) {
    return new Date(entry.timestampMs).toISOString();
  }
  return entry.timestamp;
}

/**
 * Extracts explicit external dependency host/target references only when a log line
 * explicitly cites a host/dependency/provider in an error/warning/connection event
 * (never guessed from service names).
 */
function extractExplicitExternalTargets(
  entry: ParsedLogEntry,
  knownServiceIds: Set<string>
): string[] {
  if (!isProblemLevel(entry.level) && !/\b(?:connected\s+to|connecting\s+to|dependency)\b/i.test(entry.message)) {
    return [];
  }
  const found = new Set<string>();
  const msg = entry.message;

  const patterns: RegExp[] = [
    // e.g. "host=api.payments-vendor.example"
    /\bhost=([a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}(?::\d{2,5})?)/gi,
    // e.g. "dependency db-prod.internal:5432 unreachable"
    /\bdependency\s+([a-zA-Z0-9][a-zA-Z0-9._-]*\.[a-zA-Z0-9._-]+(?::\d{2,5})?)/gi,
    // e.g. "connecting to search-cluster.internal" or "for search-cluster.internal"
    /\b(?:connecting\s+to|lookup\s+latency\s+elevated\s+for|enotfound|refused\s+connection\s+to|handshake\s+failed\s+with)\s+([a-zA-Z0-9][a-zA-Z0-9._-]*\.[a-zA-Z]{2,}(?::\d{2,5})?)/gi,
    // e.g. "postgres://...@db-prod.internal:5432/orders"
    /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|https?|grpc):\/\/(?:[^@\s/]+@)?([a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}(?::\d{2,5})?)/gi,
    // e.g. "ECONNREFUSED 10.24.8.19:5432"
    /\b(?:ECONNREFUSED|ECONNRESET|ETIMEDOUT|EHOSTUNREACH|connecting\s+to)\s+(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5})\b/gi,
  ];

  for (const re of patterns) {
    for (const m of msg.matchAll(re)) {
      const candidate = m[1]?.trim().replace(/[),;."']+$/g, '');
      if (!candidate || candidate.length < 4 || candidate.length > 80) continue;
      if (knownServiceIds.has(normalizeId(candidate))) continue;
      found.add(candidate);
    }
  }

  return Array.from(found).slice(0, 2);
}

/**
 * Checks whether an entry's message explicitly references another known observed service
 * in a directional dependency/call pattern (not merely co-occurring text).
 */
function detectExplicitMessageReferences(
  entry: ParsedLogEntry,
  knownServices: string[]
): Array<{ sourceService: string; targetService: string; phrase: string }> {
  const selfId = normalizeId(entry.service);
  if (IGNORE_SERVICE_VALUES.has(selfId)) return [];

  const msg = entry.message;
  const results: Array<{ sourceService: string; targetService: string; phrase: string }> = [];

  for (const other of knownServices) {
    const otherId = normalizeId(other);
    if (otherId === selfId || IGNORE_SERVICE_VALUES.has(otherId)) continue;
    const escaped = escapeRegex(other);

    // Caller (entry.service) -> Dependency (other)
    const outboundRe = new RegExp(
      `\\b(from|waiting\\s+for|calling|called|connecting\\s+to|proxying\\s+to|proxy\\s+to|timeout\\s+(?:calling|to|on|waiting\\s+for)|failed\\s+to\\s+(?:reach|connect\\s+to|call)|readiness\\s+probe\\s+failed\\s+for|probe\\s+failed\\s+for|dependency|upstream\\s+[^.;,]{0,40}?from|route\\s+to|forwarding\\s+to|request\\s+to)\\s+${escaped}(?![a-zA-Z0-9_-])`,
      'i'
    );
    const outMatch = msg.match(outboundRe);
    if (outMatch) {
      results.push({
        sourceService: entry.service,
        targetService: other,
        phrase: outMatch[0].trim(),
      });
      continue;
    }

    // Inbound pattern: "called by <other>" / "request from <other>" -> other depends on entry.service
    const inboundRe = new RegExp(
      `\\b(called\\s+by|invoked\\s+by|received\\s+from|request\\s+from|forwarded\\s+by)\\s+${escaped}(?![a-zA-Z0-9_-])`,
      'i'
    );
    const inMatch = msg.match(inboundRe);
    if (inMatch) {
      results.push({
        sourceService: other,
        targetService: entry.service,
        phrase: inMatch[0].trim(),
      });
    }
  }

  return results;
}

interface EdgeAccumulator {
  sourceService: string;
  targetService: string;
  signalKinds: Set<ServiceDependencySignalKind>;
  evidence: ServiceDependencyEvidence[];
  seenEvidenceKeys: Set<string>;
  sharedTraceIds: Set<string>;
  eventCount: number;
  failureCorrelationCount: number;
  deltasMs: number[];
}

function getOrCreateEdge(
  edgesMap: Map<string, EdgeAccumulator>,
  sourceService: string,
  targetService: string
): EdgeAccumulator {
  const key = `${normalizeId(sourceService)}-->${normalizeId(targetService)}`;
  let acc = edgesMap.get(key);
  if (!acc) {
    acc = {
      sourceService,
      targetService,
      signalKinds: new Set(),
      evidence: [],
      seenEvidenceKeys: new Set(),
      sharedTraceIds: new Set(),
      eventCount: 0,
      failureCorrelationCount: 0,
      deltasMs: [],
    };
    edgesMap.set(key, acc);
  }
  return acc;
}

function addEdgeEvidence(
  edgesMap: Map<string, EdgeAccumulator>,
  ev: ServiceDependencyEvidence,
  countsAsFailure: boolean
) {
  const srcId = normalizeId(ev.sourceService);
  const dstId = normalizeId(ev.targetService);
  if (!srcId || !dstId || srcId === dstId) return;

  const acc = getOrCreateEdge(edgesMap, ev.sourceService, ev.targetService);
  acc.signalKinds.add(ev.signalKind);
  if (ev.traceId) acc.sharedTraceIds.add(ev.traceId);
  if (typeof ev.deltaMs === 'number' && Number.isFinite(ev.deltaMs)) {
    acc.deltasMs.push(ev.deltaMs);
  }

  const dedupKey = `${ev.signalKind}:${ev.lineNumber}:${ev.targetLineNumber ?? ''}`;
  if (!acc.seenEvidenceKeys.has(dedupKey)) {
    acc.seenEvidenceKeys.add(dedupKey);
    acc.eventCount += 1;
    if (countsAsFailure) acc.failureCorrelationCount += 1;
    if (acc.evidence.length < MAX_EVIDENCE_PER_EDGE) {
      acc.evidence.push(ev);
    }
  }
}

function isObservedSignal(kind: ServiceDependencySignalKind): boolean {
  return (
    kind === 'explicit-metadata' ||
    kind === 'explicit-message' ||
    kind === 'shared-trace'
  );
}

const SIGNAL_PRIORITY: Record<ServiceDependencySignalKind, number> = {
  'explicit-metadata': 5,
  'explicit-message': 4,
  'shared-trace': 3,
  'shared-error-code': 2,
  'temporal-correlation': 1,
};

function computeSignalConfidence(
  kinds: Set<ServiceDependencySignalKind>,
  eventCount: number,
  sharedTraceCount: number
): number {
  let score = 0;
  if (kinds.has('explicit-metadata')) score += 90;
  if (kinds.has('explicit-message')) score = Math.max(score, 80) + (kinds.has('shared-trace') ? 10 : 0);
  if (kinds.has('shared-trace')) score = Math.max(score, 72) + Math.min(12, sharedTraceCount * 4);
  if (kinds.has('shared-error-code')) score = Math.max(score, 48);
  if (kinds.has('temporal-correlation')) score = Math.max(score, 32);

  if (eventCount >= 3) score += 5;
  if (eventCount >= 6) score += 4;
  return Math.min(98, score);
}

/**
 * Assigns topological layers from callers (layer 0, e.g. api-gateway)
 * to internal services (layer 1+) to deepest dependencies / external hosts.
 */
function assignTopologicalLayers(
  nodes: ServiceDependencyNode[],
  edges: ServiceDependencyEdge[]
): void {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const inDegree = new Map<string, number>();
  const outgoing = new Map<string, string[]>();

  for (const n of nodes) {
    inDegree.set(n.id, 0);
    outgoing.set(n.id, []);
  }
  for (const e of edges) {
    if (!byId.has(e.sourceId) || !byId.has(e.targetId)) continue;
    outgoing.get(e.sourceId)!.push(e.targetId);
    inDegree.set(e.targetId, (inDegree.get(e.targetId) ?? 0) + 1);
  }

  // Prefer observed edges when assigning clean entry -> dependency layers; fall back to all
  const queue: string[] = nodes
    .filter((n) => n.nodeKind === 'service' && (inDegree.get(n.id) ?? 0) === 0)
    .map((n) => n.id);

  const visited = new Set<string>();
  const layerMap = new Map<string, number>();
  for (const id of queue) layerMap.set(id, 0);

  let cursor = 0;
  while (cursor < queue.length) {
    const cur = queue[cursor++];
    if (visited.has(cur)) continue;
    visited.add(cur);
    const curLayer = layerMap.get(cur) ?? 0;

    for (const nextId of outgoing.get(cur) ?? []) {
      const candidate = Math.min(5, curLayer + 1);
      if ((layerMap.get(nextId) ?? -1) < candidate) {
        layerMap.set(nextId, candidate);
      }
      inDegree.set(nextId, Math.max(0, (inDegree.get(nextId) ?? 1) - 1));
      if (!visited.has(nextId)) {
        queue.push(nextId);
      }
    }
  }

  // Assign remaining nodes (cycles or isolated)
  let maxServiceLayer = 0;
  for (const n of nodes) {
    if (n.nodeKind === 'service') {
      const assigned = layerMap.get(n.id) ?? 0;
      n.layer = assigned;
      if (assigned > maxServiceLayer) maxServiceLayer = assigned;
    }
  }

  for (const n of nodes) {
    if (n.nodeKind === 'external') {
      const minDepLayer = layerMap.get(n.id) ?? maxServiceLayer + 1;
      n.layer = Math.max(maxServiceLayer + 1, minDepLayer);
    }
  }
}

/**
 * Builds an evidence-backed Service Dependency Map strictly from parsed log entries.
 * Never fabricates edges from service names alone; clearly differentiates observed
 * dependencies (metadata, explicit call/error references, shared trace IDs) from
 * inferred dependencies (shared error codes, tight temporal correlation).
 */
export function buildServiceDependencyMap(
  entries: ParsedLogEntry[]
): ServiceDependencyMap {
  const generatedAt = new Date().toISOString();

  if (entries.length === 0) {
    return {
      generatedAt,
      disclaimer: DISCLAIMER,
      summary: {
        observedServiceCount: 0,
        externalDependencyCount: 0,
        failingServiceCount: 0,
        criticalServiceCount: 0,
        observedEdgeCount: 0,
        inferredEdgeCount: 0,
        untaggedLogCount: 0,
        traceCorrelationCount: 0,
        likelyOriginServices: [],
        isMultiServiceFailure: false,
        propagationAssessment: 'No log entries available to analyze service dependencies.',
      },
      nodes: [],
      edges: [],
      propagationPaths: [],
      correlatedEvents: [],
      limitations: [
        {
          id: 'lim-empty',
          severity: 'high',
          title: 'No log entries available',
          detail: 'Upload or analyze a log file containing service identifiers to map dependencies.',
          affectedCount: 0,
        },
      ],
    };
  }

  // Sort copy chronologically when timestamps exist (preserving line order as tie-breaker)
  const ordered = [...entries].sort((a, b) => {
    if (a.timestampMs !== null && b.timestampMs !== null && a.timestampMs !== b.timestampMs) {
      return a.timestampMs - b.timestampMs;
    }
    return a.lineNumber - b.lineNumber;
  });

  // 1. Identify observed services strictly from entry metadata
  const canonicalNameById = new Map<string, string>();
  let untaggedLogCount = 0;
  let missingTimestampCount = 0;
  let traceTaggedCount = 0;

  interface ServiceStatsAcc {
    name: string;
    nodeKind: 'service' | 'external';
    totalLogs: number;
    criticalCount: number;
    errorCount: number;
    warningCount: number;
    infoCount: number;
    firstSeenMs: number | null;
    firstSeenUtc: string | null;
    lastSeenMs: number | null;
    lastSeenUtc: string | null;
    firstErrorEntry: ParsedLogEntry | null;
    errorCodes: Set<string>;
    traceIds: Set<string>;
    templates: Map<string, { sampleMessage: string; count: number; level: LogLevel; sampleLine: number }>;
    sourceBreakdown: { explicit: number; inferred: number; missing: number };
    externalEvidenceEntries: ParsedLogEntry[];
  }

  const serviceStats = new Map<string, ServiceStatsAcc>();

  const ensureNodeAcc = (
    name: string,
    nodeKind: 'service' | 'external'
  ): ServiceStatsAcc => {
    const id = normalizeId(name);
    let acc = serviceStats.get(id);
    if (!acc) {
      canonicalNameById.set(id, name);
      acc = {
        name,
        nodeKind,
        totalLogs: 0,
        criticalCount: 0,
        errorCount: 0,
        warningCount: 0,
        infoCount: 0,
        firstSeenMs: null,
        firstSeenUtc: null,
        lastSeenMs: null,
        lastSeenUtc: null,
        firstErrorEntry: null,
        errorCodes: new Set(),
        traceIds: new Set(),
        templates: new Map(),
        sourceBreakdown: { explicit: 0, inferred: 0, missing: 0 },
        externalEvidenceEntries: [],
      };
      serviceStats.set(id, acc);
    }
    return acc;
  };

  for (const entry of ordered) {
    if (entry.timestampMs === null) missingTimestampCount += 1;
    if (entry.traceId) traceTaggedCount += 1;

    const svcId = normalizeId(entry.service);
    if (IGNORE_SERVICE_VALUES.has(svcId) || entry.serviceSource === 'missing') {
      if (IGNORE_SERVICE_VALUES.has(svcId)) {
        untaggedLogCount += 1;
        continue;
      }
    }

    const acc = ensureNodeAcc(entry.service, 'service');
    acc.totalLogs += 1;

    if (entry.serviceSource === 'explicit') acc.sourceBreakdown.explicit += 1;
    else if (entry.serviceSource === 'inferred') acc.sourceBreakdown.inferred += 1;
    else acc.sourceBreakdown.missing += 1;

    if (entry.level === 'CRITICAL' || entry.level === 'FATAL') acc.criticalCount += 1;
    else if (entry.level === 'ERROR') acc.errorCount += 1;
    else if (entry.level === 'WARNING') acc.warningCount += 1;
    else if (entry.level === 'INFO' || entry.level === 'DEBUG') acc.infoCount += 1;

    const utc = toTimestampUtc(entry);
    if (entry.timestampMs !== null) {
      if (acc.firstSeenMs === null || entry.timestampMs < acc.firstSeenMs) {
        acc.firstSeenMs = entry.timestampMs;
        acc.firstSeenUtc = utc;
      }
      if (acc.lastSeenMs === null || entry.timestampMs > acc.lastSeenMs) {
        acc.lastSeenMs = entry.timestampMs;
        acc.lastSeenUtc = utc;
      }
    } else if (!acc.firstSeenUtc && utc) {
      acc.firstSeenUtc = utc;
    }

    if (isFailureLevel(entry.level)) {
      if (!acc.firstErrorEntry) {
        acc.firstErrorEntry = entry;
      } else if (
        entry.timestampMs !== null &&
        acc.firstErrorEntry.timestampMs !== null &&
        entry.timestampMs < acc.firstErrorEntry.timestampMs
      ) {
        acc.firstErrorEntry = entry;
      }
    }

    if (entry.errorCode) acc.errorCodes.add(entry.errorCode);
    if (entry.traceId) acc.traceIds.add(entry.traceId);

    if (isProblemLevel(entry.level)) {
      const tplKey = entry.normalizedMessage || entry.message;
      const existing = acc.templates.get(tplKey);
      if (existing) {
        existing.count += 1;
        if (LEVEL_RANK[entry.level] > LEVEL_RANK[existing.level]) {
          existing.level = entry.level;
        }
      } else {
        acc.templates.set(tplKey, {
          sampleMessage: entry.message,
          count: 1,
          level: entry.level,
          sampleLine: entry.lineNumber,
        });
      }
    }
  }

  const knownServiceIds = new Set(serviceStats.keys());
  const knownServiceNames = Array.from(serviceStats.values()).map((s) => s.name);

  const edgesMap = new Map<string, EdgeAccumulator>();
  const correlatedEvents: CrossServiceCorrelationEvent[] = [];
  const seenCorrelatedKeys = new Set<string>();

  const pushCorrelatedEvent = (ev: CrossServiceCorrelationEvent) => {
    const key = `${ev.lineNumber}:${ev.correlationKind}:${ev.relatedServices.join(',')}`;
    if (seenCorrelatedKeys.has(key) || correlatedEvents.length >= MAX_CORRELATED_EVENTS) return;
    seenCorrelatedKeys.add(key);
    correlatedEvents.push(ev);
  };

  // 2. Detect explicit metadata & explicit message dependencies (OBSERVED)
  for (const entry of ordered) {
    const selfId = normalizeId(entry.service);
    if (IGNORE_SERVICE_VALUES.has(selfId)) continue;
    const isFail = isProblemLevel(entry.level);
    const utc = toTimestampUtc(entry);

    // 2a. Structured metadata dependency fields
    if (entry.metadata && typeof entry.metadata === 'object') {
      for (const [rawKey, rawVal] of Object.entries(entry.metadata)) {
        if (typeof rawVal !== 'string') continue;
        const cleanVal = rawVal.trim();
        const valId = normalizeId(cleanVal);
        if (IGNORE_SERVICE_VALUES.has(valId) || valId === selfId) continue;

        const keyNorm = rawKey.toLowerCase();
        if (OUTBOUND_META_KEYS.has(keyNorm)) {
          const isExternal = !knownServiceIds.has(valId);
          if (isExternal) {
            const ext = ensureNodeAcc(cleanVal, 'external');
            ext.totalLogs += 1;
            if (isFailureLevel(entry.level)) ext.errorCount += 1;
            else if (entry.level === 'WARNING') ext.warningCount += 1;
            ext.externalEvidenceEntries.push(entry);
            if (!ext.firstSeenUtc && utc) ext.firstSeenUtc = utc;
            if (isFailureLevel(entry.level) && !ext.firstErrorEntry) ext.firstErrorEntry = entry;
          }
          addEdgeEvidence(
            edgesMap,
            {
              signalKind: 'explicit-metadata',
              relationshipType: 'observed',
              lineNumber: entry.lineNumber,
              timestampUtc: utc,
              sourceService: entry.service,
              targetService: canonicalNameById.get(valId) ?? cleanVal,
              traceId: entry.traceId,
              errorCode: entry.errorCode ?? null,
              excerpt: entry.message.slice(0, 200),
              rationale: `Log metadata field "${rawKey}=${cleanVal}" explicitly identifies ${cleanVal} as a dependency of ${entry.service}.`,
            },
            isFail
          );
          pushCorrelatedEvent({
            id: `corr-meta-${entry.lineNumber}-${valId}`,
            lineNumber: entry.lineNumber,
            timestampUtc: utc,
            level: entry.level,
            service: entry.service,
            relatedServices: [canonicalNameById.get(valId) ?? cleanVal],
            correlationKind: 'explicit-reference',
            relationshipType: 'observed',
            traceId: entry.traceId,
            errorCode: entry.errorCode ?? null,
            message: entry.message.slice(0, 200),
            rationale: `Structured metadata "${rawKey}=${cleanVal}" links ${entry.service} → ${cleanVal}.`,
          });
        } else if (INBOUND_META_KEYS.has(keyNorm)) {
          if (!knownServiceIds.has(valId)) {
            const ext = ensureNodeAcc(cleanVal, 'service');
            ext.totalLogs += 0;
          }
          addEdgeEvidence(
            edgesMap,
            {
              signalKind: 'explicit-metadata',
              relationshipType: 'observed',
              lineNumber: entry.lineNumber,
              timestampUtc: utc,
              sourceService: canonicalNameById.get(valId) ?? cleanVal,
              targetService: entry.service,
              traceId: entry.traceId,
              errorCode: entry.errorCode ?? null,
              excerpt: entry.message.slice(0, 200),
              rationale: `Log metadata field "${rawKey}=${cleanVal}" explicitly identifies ${cleanVal} as calling ${entry.service}.`,
            },
            isFail
          );
        }
      }
    }

    // 2b. Explicit directional message references to another known observed service
    const msgRefs = detectExplicitMessageReferences(entry, knownServiceNames);
    for (const ref of msgRefs) {
      addEdgeEvidence(
        edgesMap,
        {
          signalKind: 'explicit-message',
          relationshipType: 'observed',
          lineNumber: entry.lineNumber,
          timestampUtc: utc,
          sourceService: ref.sourceService,
          targetService: ref.targetService,
          traceId: entry.traceId,
          errorCode: entry.errorCode ?? null,
          excerpt: entry.message.slice(0, 200),
          rationale: `Line ${entry.lineNumber} explicitly references "${ref.phrase}", linking ${ref.sourceService} → ${ref.targetService}.`,
        },
        isFail
      );
      if (isFail) {
        pushCorrelatedEvent({
          id: `corr-msg-${entry.lineNumber}-${normalizeId(ref.targetService)}`,
          lineNumber: entry.lineNumber,
          timestampUtc: utc,
          level: entry.level,
          service: entry.service,
          relatedServices: [ref.sourceService === entry.service ? ref.targetService : ref.sourceService],
          correlationKind: 'explicit-reference',
          relationshipType: 'observed',
          traceId: entry.traceId,
          errorCode: entry.errorCode ?? null,
          message: entry.message.slice(0, 200),
          rationale: `Explicit message reference "${ref.phrase}".`,
        });
      }
    }

    // 2c. Explicit external dependency hosts (e.g. db-prod.internal:5432, api.payments-vendor.example)
    const extTargets = extractExplicitExternalTargets(entry, knownServiceIds);
    for (const targetHost of extTargets) {
      const hostId = normalizeId(targetHost);
      const extNode = ensureNodeAcc(targetHost, 'external');
      extNode.externalEvidenceEntries.push(entry);
      if (entry.level === 'CRITICAL' || entry.level === 'FATAL') extNode.criticalCount += 1;
      else if (entry.level === 'ERROR') extNode.errorCount += 1;
      else if (entry.level === 'WARNING') extNode.warningCount += 1;
      else extNode.infoCount += 1;
      extNode.totalLogs += 1;

      if (entry.timestampMs !== null) {
        if (extNode.firstSeenMs === null || entry.timestampMs < extNode.firstSeenMs) {
          extNode.firstSeenMs = entry.timestampMs;
          extNode.firstSeenUtc = utc;
        }
        if (extNode.lastSeenMs === null || entry.timestampMs > extNode.lastSeenMs) {
          extNode.lastSeenMs = entry.timestampMs;
          extNode.lastSeenUtc = utc;
        }
      }
      if (isFailureLevel(entry.level) && !extNode.firstErrorEntry) {
        extNode.firstErrorEntry = entry;
      }
      if (entry.errorCode) extNode.errorCodes.add(entry.errorCode);
      if (entry.traceId) extNode.traceIds.add(entry.traceId);

      addEdgeEvidence(
        edgesMap,
        {
          signalKind: 'explicit-message',
          relationshipType: 'observed',
          lineNumber: entry.lineNumber,
          timestampUtc: utc,
          sourceService: entry.service,
          targetService: canonicalNameById.get(hostId) ?? targetHost,
          traceId: entry.traceId,
          errorCode: entry.errorCode ?? null,
          excerpt: entry.message.slice(0, 200),
          rationale: `Line ${entry.lineNumber} explicitly reports ${entry.service} connecting to external target ${targetHost}.`,
        },
        isFail
      );
    }
  }

  // Helper to check if we already have an observed edge in either direction
  const hasObservedDirection = (aId: string, bId: string): 'ab' | 'ba' | null => {
    const ab = edgesMap.get(`${aId}-->${bId}`);
    if (ab && Array.from(ab.signalKinds).some(isObservedSignal)) return 'ab';
    const ba = edgesMap.get(`${bId}-->${aId}`);
    if (ba && Array.from(ba.signalKinds).some(isObservedSignal)) return 'ba';
    return null;
  };

  // 3. Detect shared trace-ID correlations across distinct services (OBSERVED)
  const byTrace = new Map<string, ParsedLogEntry[]>();
  for (const entry of ordered) {
    if (!entry.traceId) continue;
    if (IGNORE_SERVICE_VALUES.has(normalizeId(entry.service))) continue;
    const list = byTrace.get(entry.traceId) ?? [];
    list.push(entry);
    byTrace.set(entry.traceId, list);
  }

  let traceCorrelationCount = 0;
  for (const [traceId, traceEntries] of byTrace.entries()) {
    const distinctServices = Array.from(new Set(traceEntries.map((e) => normalizeId(e.service))));
    if (distinctServices.length < 2) continue;
    traceCorrelationCount += 1;

    for (let i = 0; i < traceEntries.length - 1; i++) {
      const a = traceEntries[i];
      const b = traceEntries[i + 1];
      const aId = normalizeId(a.service);
      const bId = normalizeId(b.service);
      if (aId === bId) continue;

      const deltaMs =
        a.timestampMs !== null && b.timestampMs !== null
          ? b.timestampMs - a.timestampMs
          : null;

      // Determine caller -> dependency direction carefully:
      // 1. Respect an already-observed explicit metadata/message direction
      // 2. If `b` is a gateway/caller logging an upstream error after `a` failed, `b -> a`
      // 3. Otherwise default to chronological request order `a -> b`
      const existingDir = hasObservedDirection(aId, bId);
      let sourceEntry = a;
      let targetEntry = b;
      if (existingDir === 'ba') {
        sourceEntry = b;
        targetEntry = a;
      } else if (
        existingDir === null &&
        /\b(?:upstream|502|503|504|gateway\s+timeout|waiting\s+for)\b/i.test(b.message) &&
        isFailureLevel(a.level)
      ) {
        sourceEntry = b;
        targetEntry = a;
      }

      addEdgeEvidence(
        edgesMap,
        {
          signalKind: 'shared-trace',
          relationshipType: 'observed',
          lineNumber: sourceEntry.lineNumber,
          targetLineNumber: targetEntry.lineNumber,
          timestampUtc: toTimestampUtc(sourceEntry),
          sourceService: sourceEntry.service,
          targetService: targetEntry.service,
          traceId,
          errorCode: targetEntry.errorCode ?? sourceEntry.errorCode ?? null,
          excerpt: `${a.service} (L${a.lineNumber}): ${a.message.slice(0, 95)} ↔ ${b.service} (L${b.lineNumber}): ${b.message.slice(0, 95)}`,
          rationale: `Both services logged events under shared trace_id=${traceId}${deltaMs !== null ? ` (${formatMsShort(deltaMs)} apart)` : ''}.`,
          deltaMs,
        },
        isProblemLevel(a.level) || isProblemLevel(b.level)
      );

      pushCorrelatedEvent({
        id: `corr-trace-${traceId}-${b.lineNumber}`,
        lineNumber: b.lineNumber,
        timestampUtc: toTimestampUtc(b),
        level: b.level,
        service: b.service,
        relatedServices: [a.service],
        correlationKind: 'shared-trace',
        relationshipType: 'observed',
        traceId,
        errorCode: b.errorCode ?? a.errorCode ?? null,
        message: b.message.slice(0, 200),
        rationale: `Correlated with ${a.service} L${a.lineNumber} via trace_id=${traceId}${deltaMs !== null ? ` (+${formatMsShort(deltaMs)})` : ''}.`,
      });
    }
  }

  // 4. Detect shared error-code overlap across distinct services (INFERRED)
  const problemEntries = ordered.filter(
    (e) => isProblemLevel(e.level) && !IGNORE_SERVICE_VALUES.has(normalizeId(e.service))
  );
  const byErrorCode = new Map<string, ParsedLogEntry[]>();
  for (const entry of problemEntries) {
    if (!entry.errorCode) continue;
    const list = byErrorCode.get(entry.errorCode) ?? [];
    list.push(entry);
    byErrorCode.set(entry.errorCode, list);
  }

  for (const [errorCode, codeEntries] of byErrorCode.entries()) {
    const distinctSvc = Array.from(new Set(codeEntries.map((e) => normalizeId(e.service))));
    if (distinctSvc.length < 2) continue;

    for (let i = 0; i < codeEntries.length; i++) {
      for (let j = i + 1; j < codeEntries.length; j++) {
        const a = codeEntries[i];
        const b = codeEntries[j];
        const aId = normalizeId(a.service);
        const bId = normalizeId(b.service);
        if (aId === bId) continue;

        const deltaMs =
          a.timestampMs !== null && b.timestampMs !== null
            ? b.timestampMs - a.timestampMs
            : null;
        if (deltaMs !== null && deltaMs > ERROR_CODE_WINDOW_MS) continue;
        if (deltaMs === null && Math.abs(b.lineNumber - a.lineNumber) > 20) continue;

        // Don't create noisy reverse inferred edge if an observed link already exists
        if (hasObservedDirection(aId, bId)) continue;

        addEdgeEvidence(
          edgesMap,
          {
            signalKind: 'shared-error-code',
            relationshipType: 'inferred',
            lineNumber: b.lineNumber,
            targetLineNumber: a.lineNumber,
            timestampUtc: toTimestampUtc(b),
            sourceService: b.service,
            targetService: a.service,
            traceId: b.traceId ?? a.traceId,
            errorCode,
            excerpt: `${a.service} (L${a.lineNumber}) & ${b.service} (L${b.lineNumber}) both reported ${errorCode}`,
            rationale: `Inferred link: both services emitted error code ${errorCode}${deltaMs !== null ? ` within ${formatMsShort(deltaMs)}` : ''}. Shared error codes can indicate a common dependency or concurrent fault, not necessarily a direct call.`,
            deltaMs,
          },
          true
        );

        pushCorrelatedEvent({
          id: `corr-code-${errorCode}-${a.lineNumber}-${b.lineNumber}`,
          lineNumber: b.lineNumber,
          timestampUtc: toTimestampUtc(b),
          level: b.level,
          service: b.service,
          relatedServices: [a.service],
          correlationKind: 'shared-error-code',
          relationshipType: 'inferred',
          traceId: b.traceId,
          errorCode,
          message: b.message.slice(0, 200),
          rationale: `Both ${a.service} (L${a.lineNumber}) and ${b.service} (L${b.lineNumber}) reported ${errorCode}.`,
        });
        break; // Limit pairwise fan-out per entry
      }
    }
  }

  // 5. Detect tight cross-service temporal correlations (INFERRED — strictly gated by time window)
  // Requires real timestamps so we never fabricate timing correlations from arbitrary line adjacency!
  const timedProblems = problemEntries.filter((e) => e.timestampMs !== null);
  const temporalPairSeen = new Set<string>();
  for (let i = 0; i < timedProblems.length; i++) {
    const a = timedProblems[i];
    const aId = normalizeId(a.service);
    if (!isFailureLevel(a.level) && a.level !== 'WARNING') continue;

    for (let j = i + 1; j < timedProblems.length; j++) {
      const b = timedProblems[j];
      const deltaMs = b.timestampMs! - a.timestampMs!;
      if (deltaMs > TEMPORAL_CORRELATION_WINDOW_MS) break;
      if (deltaMs <= 0) continue;

      const bId = normalizeId(b.service);
      if (aId === bId) continue;

      // Skip if there is already an observed or error-code edge between these two services
      if (hasObservedDirection(aId, bId)) continue;
      if (edgesMap.has(`${aId}-->${bId}`) || edgesMap.has(`${bId}-->${aId}`)) continue;

      // Only infer propagation when at least one side is a real failure (ERROR/CRITICAL/FATAL)
      // and at least one of the messages suggests systemic/impact escalation (or both are CRITICAL/FATAL)
      if (!isFailureLevel(a.level) && !isFailureLevel(b.level)) continue;
      const bothSevere =
        (a.level === 'CRITICAL' || a.level === 'FATAL') &&
        (b.level === 'CRITICAL' || b.level === 'FATAL');
      const impliesPropagation =
        bothSevere ||
        deltaMs <= 12_000 ||
        /\b(?:upstream|downstream|dependency|timeout|stalled|degraded|partition|unreachable|circuit\s+breaker|503|504)\b/i.test(
          `${a.message} ${b.message}`
        );
      if (!impliesPropagation) continue;

      const pairKey = [aId, bId].sort().join('|');
      if (temporalPairSeen.has(pairKey)) continue;
      temporalPairSeen.add(pairKey);

      // Direction: `b` (downstream impact occurring later) -> `a` (earlier failing service)
      addEdgeEvidence(
        edgesMap,
        {
          signalKind: 'temporal-correlation',
          relationshipType: 'inferred',
          lineNumber: b.lineNumber,
          targetLineNumber: a.lineNumber,
          timestampUtc: toTimestampUtc(b),
          sourceService: b.service,
          targetService: a.service,
          traceId: b.traceId ?? a.traceId,
          errorCode: b.errorCode ?? a.errorCode ?? null,
          excerpt: `${a.service} ${a.level} (L${a.lineNumber}) preceded ${b.service} ${b.level} (L${b.lineNumber}) by ${formatMsShort(deltaMs)}`,
          rationale: `Inferred from timing only: ${b.service} logged a ${b.level} ${formatMsShort(deltaMs)} after ${a.service} logged a ${a.level}. No shared trace ID or explicit call reference confirms a direct dependency.`,
          deltaMs,
        },
        true
      );

      pushCorrelatedEvent({
        id: `corr-time-${a.lineNumber}-${b.lineNumber}`,
        lineNumber: b.lineNumber,
        timestampUtc: toTimestampUtc(b),
        level: b.level,
        service: b.service,
        relatedServices: [a.service],
        correlationKind: 'temporal-window',
        relationshipType: 'inferred',
        traceId: b.traceId,
        errorCode: b.errorCode ?? null,
        message: b.message.slice(0, 200),
        rationale: `Occurred ${formatMsShort(deltaMs)} after ${a.service} ${a.level} (L${a.lineNumber}) without a shared trace ID.`,
      });
    }
  }

  // 6. Materialize final edges with failure-direction analysis
  const edges: ServiceDependencyEdge[] = [];
  for (const acc of edgesMap.values()) {
    const srcId = normalizeId(acc.sourceService);
    const dstId = normalizeId(acc.targetService);
    const srcAcc = serviceStats.get(srcId);
    const dstAcc = serviceStats.get(dstId);
    if (!srcAcc || !dstAcc) continue;

    const kindsSorted = Array.from(acc.signalKinds).sort(
      (a, b) => SIGNAL_PRIORITY[b] - SIGNAL_PRIORITY[a]
    );
    const primarySignal = kindsSorted[0];
    const hasObserved = kindsSorted.some(isObservedSignal);
    const relationshipType: 'observed' | 'inferred' = hasObserved ? 'observed' : 'inferred';

    const avgDeltaMs =
      acc.deltasMs.length > 0
        ? Math.round(acc.deltasMs.reduce((s, v) => s + v, 0) / acc.deltasMs.length)
        : null;

    const srcFailMs = srcAcc.firstErrorEntry?.timestampMs ?? null;
    const dstFailMs = dstAcc.firstErrorEntry?.timestampMs ?? null;
    const srcHasFail = Boolean(srcAcc.firstErrorEntry) || srcAcc.errorCount + srcAcc.criticalCount > 0;
    const dstHasFail = Boolean(dstAcc.firstErrorEntry) || dstAcc.errorCount + dstAcc.criticalCount > 0;

    let failureDirection: ServiceDependencyEdge['failureDirection'] = 'no-failure-evidence';
    if (srcHasFail && dstHasFail) {
      if (srcFailMs !== null && dstFailMs !== null) {
        if (dstFailMs < srcFailMs) failureDirection = 'target-failed-first';
        else if (srcFailMs < dstFailMs) failureDirection = 'source-failed-first';
        else failureDirection = 'both-failing';
      } else {
        failureDirection = 'both-failing';
      }
    } else if (dstHasFail) {
      failureDirection = 'target-failed-first';
    } else if (srcHasFail) {
      failureDirection = 'source-failed-first';
    }

    const label =
      primarySignal === 'explicit-metadata'
        ? 'Metadata link'
        : primarySignal === 'explicit-message'
          ? acc.sharedTraceIds.size > 0
            ? `Ref + trace (${acc.sharedTraceIds.size})`
            : 'Explicit ref'
          : primarySignal === 'shared-trace'
            ? `Trace (${acc.sharedTraceIds.size})`
            : primarySignal === 'shared-error-code'
              ? 'Shared code'
              : avgDeltaMs !== null
                ? `~${formatMsShort(avgDeltaMs)} apart`
                : 'Timing only';

    const summary =
      relationshipType === 'observed'
        ? `${acc.sourceService} references or shares trace context with ${acc.targetService} (${acc.eventCount} evidence link${acc.eventCount === 1 ? '' : 's'}).`
        : `Inferred relationship between ${acc.sourceService} and ${acc.targetService} based on ${primarySignal === 'shared-error-code' ? 'matching error codes' : 'temporal proximity'} — verify in architecture/tracing.`;

    edges.push({
      id: `dep-${srcId}--${dstId}`,
      sourceId: srcId,
      targetId: dstId,
      sourceService: acc.sourceService,
      targetService: acc.targetService,
      relationshipType,
      primarySignal,
      signalKinds: kindsSorted,
      confidenceScore: computeSignalConfidence(
        acc.signalKinds,
        acc.eventCount,
        acc.sharedTraceIds.size
      ),
      eventCount: acc.eventCount,
      sharedTraceCount: acc.sharedTraceIds.size,
      failureCorrelationCount: acc.failureCorrelationCount,
      failureDirection,
      avgDeltaMs,
      label,
      summary,
      evidence: acc.evidence,
    });
  }

  edges.sort((a, b) => {
    if (a.relationshipType !== b.relationshipType) {
      return a.relationshipType === 'observed' ? -1 : 1;
    }
    return b.confidenceScore - a.confidenceScore || b.eventCount - a.eventCount;
  });

  // 7. Build service nodes with upstream/downstream sets & propagation roles
  const upstreamByNode = new Map<string, string[]>();
  const downstreamByNode = new Map<string, string[]>();
  const obsCountByNode = new Map<string, number>();
  const infCountByNode = new Map<string, number>();

  for (const e of edges) {
    const upList = upstreamByNode.get(e.sourceId) ?? [];
    if (!upList.includes(e.targetService)) upList.push(e.targetService);
    upstreamByNode.set(e.sourceId, upList);

    const downList = downstreamByNode.get(e.targetId) ?? [];
    if (!downList.includes(e.sourceService)) downList.push(e.sourceService);
    downstreamByNode.set(e.targetId, downList);

    if (e.relationshipType === 'observed') {
      obsCountByNode.set(e.sourceId, (obsCountByNode.get(e.sourceId) ?? 0) + 1);
      obsCountByNode.set(e.targetId, (obsCountByNode.get(e.targetId) ?? 0) + 1);
    } else {
      infCountByNode.set(e.sourceId, (infCountByNode.get(e.sourceId) ?? 0) + 1);
      infCountByNode.set(e.targetId, (infCountByNode.get(e.targetId) ?? 0) + 1);
    }
  }

  const failingServiceIds = new Set(
    Array.from(serviceStats.entries())
      .filter(([, acc]) => acc.errorCount + acc.criticalCount > 0)
      .map(([id]) => id)
  );

  const nodes: ServiceDependencyNode[] = Array.from(serviceStats.entries()).map(([id, acc]) => {
    const failures = acc.errorCount + acc.criticalCount;
    const errorRate =
      acc.totalLogs > 0 ? Number(((failures / acc.totalLogs) * 100).toFixed(1)) : 0;
    const status = computeStatus(acc.criticalCount, acc.errorCount, acc.warningCount, errorRate);

    const upstreamDependencies = upstreamByNode.get(id) ?? [];
    const downstreamDependents = downstreamByNode.get(id) ?? [];

    const hasFailingUpstream = upstreamDependencies.some((u) =>
      failingServiceIds.has(normalizeId(u))
    );
    const hasFailingDownstream = downstreamDependents.some((d) =>
      failingServiceIds.has(normalizeId(d))
    );

    let propagationRole: ServicePropagationRole = 'healthy';
    if (failures > 0) {
      if (!hasFailingUpstream && hasFailingDownstream) {
        propagationRole = 'likely-origin';
      } else if (hasFailingUpstream && hasFailingDownstream) {
        propagationRole = 'propagator';
      } else if (hasFailingUpstream && !hasFailingDownstream) {
        propagationRole = 'impacted-downstream';
      } else {
        propagationRole = 'isolated-failure';
      }
    }

    const topErrorTemplates = Array.from(acc.templates.entries())
      .sort((a, b) => b[1].count - a[1].count || LEVEL_RANK[b[1].level] - LEVEL_RANK[a[1].level])
      .slice(0, 5)
      .map(([template, meta]) => ({
        template,
        sampleMessage: meta.sampleMessage,
        count: meta.count,
        level: meta.level,
        sampleLine: meta.sampleLine,
      }));

    const incidentSummary =
      acc.nodeKind === 'external'
        ? `External dependency referenced in ${acc.totalLogs} log line(s)${failures > 0 ? `, including ${failures} failure signal(s)` : ''}.`
        : failures === 0
          ? acc.warningCount > 0
            ? `No error-level failures recorded (${acc.warningCount} warning${acc.warningCount === 1 ? '' : 's'}).`
            : `Healthy across ${acc.totalLogs} parsed log event(s).`
          : propagationRole === 'likely-origin'
            ? `${failures} failure(s) recorded first with no failing upstream dependency detected; ${downstreamDependents.length} dependent(s) may be affected.`
            : propagationRole === 'impacted-downstream'
              ? `${failures} failure(s) recorded alongside failing upstream dependency (${upstreamDependencies.filter((u) => failingServiceIds.has(normalizeId(u))).join(', ')}).`
              : propagationRole === 'propagator'
                ? `${failures} failure(s) observed between failing upstream and downstream services.`
                : `${failures} failure(s) localized to ${acc.name} without linked failing dependencies in these logs.`;

    return {
      id,
      name: acc.name,
      nodeKind: acc.nodeKind,
      status,
      propagationRole,
      totalLogs: acc.totalLogs,
      criticalCount: acc.criticalCount,
      errorCount: acc.errorCount,
      warningCount: acc.warningCount,
      infoCount: acc.infoCount,
      errorRate,
      firstSeenUtc: acc.firstSeenUtc,
      lastSeenUtc: acc.lastSeenUtc,
      firstErrorLine: acc.firstErrorEntry?.lineNumber ?? null,
      firstErrorUtc: acc.firstErrorEntry ? toTimestampUtc(acc.firstErrorEntry) : null,
      firstErrorMessage: acc.firstErrorEntry?.message ?? null,
      topErrorTemplates,
      errorCodes: Array.from(acc.errorCodes).slice(0, 12),
      traceIds: Array.from(acc.traceIds).slice(0, 12),
      upstreamDependencies,
      downstreamDependents,
      observedLinkCount: obsCountByNode.get(id) ?? 0,
      inferredLinkCount: infCountByNode.get(id) ?? 0,
      sourceBreakdown: acc.sourceBreakdown,
      incidentSummary,
      layer: 0,
    };
  });

  assignTopologicalLayers(nodes, edges);

  nodes.sort((a, b) => {
    if (a.layer !== b.layer) return a.layer - b.layer;
    return b.errorCount + b.criticalCount - (a.errorCount + a.criticalCount) || a.name.localeCompare(b.name);
  });

  // 8. Build propagation paths (observed trace chains + inferred failure-time sequences)
  const propagationPaths: ServicePropagationPath[] = [];

  for (const [traceId, traceEntries] of byTrace.entries()) {
    const svcEvents = traceEntries.filter((e) => !IGNORE_SERVICE_VALUES.has(normalizeId(e.service)));
    const uniqueSvcs = Array.from(new Set(svcEvents.map((e) => normalizeId(e.service))));
    if (uniqueSvcs.length < 2) continue;
    if (!svcEvents.some((e) => isProblemLevel(e.level))) continue;

    // One representative event per service jump
    const compact: ParsedLogEntry[] = [];
    for (const ev of svcEvents) {
      if (compact.length === 0 || normalizeId(compact[compact.length - 1].service) !== normalizeId(ev.service)) {
        compact.push(ev);
      } else if (LEVEL_RANK[ev.level] > LEVEL_RANK[compact[compact.length - 1].level]) {
        compact[compact.length - 1] = ev;
      }
    }

    const steps: ServicePropagationStep[] = compact.map((ev, idx) => {
      const prev = idx > 0 ? compact[idx - 1] : null;
      const deltaMs =
        prev && ev.timestampMs !== null && prev.timestampMs !== null
          ? ev.timestampMs - prev.timestampMs
          : null;
      return {
        service: ev.service,
        nodeKind: 'service',
        status: computeStatus(
          ev.level === 'CRITICAL' || ev.level === 'FATAL' ? 1 : 0,
          ev.level === 'ERROR' ? 1 : 0,
          ev.level === 'WARNING' ? 1 : 0,
          isFailureLevel(ev.level) ? 100 : 0
        ),
        lineNumber: ev.lineNumber,
        timestampUtc: toTimestampUtc(ev),
        level: ev.level,
        message: ev.message.slice(0, 160),
        roleInPath:
          idx === 0
            ? 'origin'
            : idx === compact.length - 1
              ? 'downstream-impact'
              : 'intermediate',
        linkTypeToPrev: idx > 0 ? 'observed' : undefined,
        signalKindToPrev: idx > 0 ? 'shared-trace' : undefined,
        deltaMsFromPrev: deltaMs,
      };
    });

    const firstMs = compact[0].timestampMs;
    const lastMs = compact[compact.length - 1].timestampMs;
    const totalSpanMs = firstMs !== null && lastMs !== null ? Math.max(0, lastMs - firstMs) : null;

    propagationPaths.push({
      id: `path-trace-${traceId}`,
      title: `Trace ${traceId}: ${steps.map((s) => s.service).join(' → ')}`,
      classification: 'observed',
      traceId,
      services: steps.map((s) => s.service),
      totalSpanMs,
      summary: `Observed cross-service sequence under shared trace_id=${traceId}${totalSpanMs !== null ? ` spanning ${formatMsShort(totalSpanMs)}` : ''}.`,
      steps,
    });
    if (propagationPaths.length >= MAX_PROPAGATION_PATHS) break;
  }

  // Add top failing edge paths if trace paths didn't cover observed/inferred failure propagation
  for (const edge of edges) {
    if (propagationPaths.length >= MAX_PROPAGATION_PATHS) break;
    if (edge.failureDirection === 'no-failure-evidence') continue;
    const srcNode = nodes.find((n) => n.id === edge.sourceId);
    const dstNode = nodes.find((n) => n.id === edge.targetId);
    if (!srcNode || !dstNode) continue;

    // Order path chronologically from earlier-failing dependency -> impacted service
    const origin = edge.failureDirection === 'source-failed-first' ? srcNode : dstNode;
    const impact = origin.id === srcNode.id ? dstNode : srcNode;
    const alreadyCovered = propagationPaths.some(
      (p) =>
        p.services.includes(origin.name) &&
        p.services.includes(impact.name) &&
        p.classification === edge.relationshipType
    );
    if (alreadyCovered) continue;

    const originMs = origin.firstErrorUtc ? Date.parse(origin.firstErrorUtc) : null;
    const impactMs = impact.firstErrorUtc ? Date.parse(impact.firstErrorUtc) : null;
    const spanMs =
      originMs !== null && impactMs !== null && Number.isFinite(originMs) && Number.isFinite(impactMs)
        ? Math.max(0, impactMs - originMs)
        : null;

    propagationPaths.push({
      id: `path-edge-${edge.id}`,
      title: `${origin.name} → ${impact.name}`,
      classification: edge.relationshipType,
      traceId: edge.evidence.find((e) => e.traceId)?.traceId ?? null,
      services: [origin.name, impact.name],
      totalSpanMs: spanMs,
      summary:
        edge.relationshipType === 'observed'
          ? `Observed ${edge.label.toLowerCase()} linking failing ${origin.name} with ${impact.name}.`
          : `Inferred timing/code link: ${origin.name} failed before ${impact.name} — verify direct dependency.`,
      steps: [
        {
          service: origin.name,
          nodeKind: origin.nodeKind,
          status: origin.status,
          lineNumber: origin.firstErrorLine ?? edge.evidence[0]?.lineNumber ?? 1,
          timestampUtc: origin.firstErrorUtc,
          level: origin.criticalCount > 0 ? 'CRITICAL' : 'ERROR',
          message: origin.firstErrorMessage ?? origin.incidentSummary,
          roleInPath: 'origin',
          deltaMsFromPrev: null,
        },
        {
          service: impact.name,
          nodeKind: impact.nodeKind,
          status: impact.status,
          lineNumber: impact.firstErrorLine ?? edge.evidence[0]?.lineNumber ?? 1,
          timestampUtc: impact.firstErrorUtc,
          level: impact.criticalCount > 0 ? 'CRITICAL' : 'ERROR',
          message: impact.firstErrorMessage ?? impact.incidentSummary,
          roleInPath: 'downstream-impact',
          linkTypeToPrev: edge.relationshipType,
          signalKindToPrev: edge.primarySignal,
          deltaMsFromPrev: spanMs,
        },
      ],
    });
  }

  // 9. Surface honest limitations where log evidence is missing
  const limitations: ServiceDependencyLimitation[] = [];
  const internalServices = nodes.filter((n) => n.nodeKind === 'service');
  const externalNodes = nodes.filter((n) => n.nodeKind === 'external');
  const observedEdgeCount = edges.filter((e) => e.relationshipType === 'observed').length;
  const inferredEdgeCount = edges.filter((e) => e.relationshipType === 'inferred').length;

  if (untaggedLogCount > 0) {
    limitations.push({
      id: 'lim-missing-service',
      severity: untaggedLogCount >= entries.length * 0.25 ? 'high' : 'warning',
      title: `${untaggedLogCount} log line(s) missing service metadata`,
      detail: 'Entries without a service label cannot be attributed to nodes or dependency edges.',
      affectedCount: untaggedLogCount,
    });
  }
  if (internalServices.length <= 1 && externalNodes.length === 0) {
    limitations.push({
      id: 'lim-single-service',
      severity: 'info',
      title: 'Single service detected in logs',
      detail: 'Only one internal service was found. Upload aggregated logs from multiple services to map cross-service propagation.',
      affectedCount: internalServices.length,
    });
  }
  if (traceTaggedCount === 0 && internalServices.length >= 2) {
    limitations.push({
      id: 'lim-no-traces',
      severity: 'warning',
      title: 'No trace or request correlation IDs present',
      detail: 'Without trace_id/request_id fields, cross-service links rely on explicit message references, error codes, or timing windows.',
      affectedCount: entries.length,
    });
  }
  if (missingTimestampCount > 0) {
    limitations.push({
      id: 'lim-missing-timestamps',
      severity: 'warning',
      title: `${missingTimestampCount} log line(s) missing timestamps`,
      detail: 'Ordering between upstream and downstream failures cannot be verified for untimed events.',
      affectedCount: missingTimestampCount,
    });
  }
  if (edges.length === 0 && internalServices.length >= 2) {
    limitations.push({
      id: 'lim-no-edges',
      severity: 'info',
      title: 'No cross-service dependencies verified',
      detail: 'Multiple services were logged, but no shared trace IDs, explicit call references, or tight failure correlations were found. No dependencies were invented from service names.',
      affectedCount: internalServices.length,
    });
  } else if (observedEdgeCount === 0 && inferredEdgeCount > 0) {
    limitations.push({
      id: 'lim-inferred-only',
      severity: 'warning',
      title: 'All detected links are inferred',
      detail: 'No direct trace IDs or explicit call metadata confirmed these links. Treat dashed edges as hypotheses to verify in tracing or service configs.',
      affectedCount: inferredEdgeCount,
    });
  }

  const failingInternalCount = internalServices.filter((s) => s.errorCount + s.criticalCount > 0).length;
  const criticalServiceCount = internalServices.filter((s) => s.status === 'Critical').length;
  const likelyOriginServices = nodes
    .filter((n) => n.propagationRole === 'likely-origin' || (failingInternalCount === 1 && n.nodeKind === 'service' && n.errorCount + n.criticalCount > 0))
    .map((n) => n.name);

  const isMultiServiceFailure = failingInternalCount >= 2;
  let propagationAssessment = '';
  if (failingInternalCount === 0) {
    propagationAssessment = 'No error-level failures detected across observed services.';
  } else if (failingInternalCount === 1) {
    const solo = internalServices.find((s) => s.errorCount + s.criticalCount > 0)!;
    propagationAssessment = `Failures appear localized to ${solo.name} (${solo.errorCount + solo.criticalCount} error/critical event(s)); no other internal service logged failures.`;
  } else if (observedEdgeCount > 0 && likelyOriginServices.length > 0) {
    propagationAssessment = `Multi-service failure across ${failingInternalCount} services. Earliest unblocked failure signal points to ${likelyOriginServices.join(', ')} with ${observedEdgeCount} observed cross-service link(s) to verify.`;
  } else if (inferredEdgeCount > 0) {
    propagationAssessment = `Multi-service failure across ${failingInternalCount} services with ${inferredEdgeCount} inferred timing/error-code link(s) and no confirmed trace proof.`;
  } else {
    propagationAssessment = `${failingInternalCount} services recorded failures independently without confirmed cross-service correlation evidence.`;
  }

  return {
    generatedAt,
    disclaimer: DISCLAIMER,
    summary: {
      observedServiceCount: internalServices.length,
      externalDependencyCount: externalNodes.length,
      failingServiceCount: failingInternalCount,
      criticalServiceCount,
      observedEdgeCount,
      inferredEdgeCount,
      untaggedLogCount,
      traceCorrelationCount,
      likelyOriginServices,
      isMultiServiceFailure,
      propagationAssessment,
    },
    nodes,
    edges,
    propagationPaths,
    correlatedEvents: correlatedEvents.slice(0, MAX_CORRELATED_EVENTS),
    limitations,
  };
}
