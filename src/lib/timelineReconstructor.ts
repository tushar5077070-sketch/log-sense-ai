import type {
  AnomalySpike,
  LogLevel,
  ParsedLogEntry,
  ReconstructedTimeline,
  SeverityCategory,
  TimelineCascadeChain,
  TimelineCascadeStep,
  TimelineDataQualityGap,
  TimelineEventNode,
  TimelineEvidenceTier,
  TimelineHighlightKind,
  TimelineMilestoneRef,
  TimelineRelationship,
  TimelineTimestampStats,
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

const RECOVERY_RE =
  /\b(recovered|restored|reconnected|circuit(?:_|\s|-)?breaker\s+(?:closed|reset)|health\s+check\s+(?:ok|passed)|back\s+online|connection\s+re-established|succeeded\s+after\s+retr)/i;

const PROPAGATION_HINT_RE =
  /\b(timeout|timed\s*out|connection\s+refused|pool\s+exhausted|unavailable|circuit\s+breaker|502|503|504|bad\s+gateway|deadlock|oom|out\s+of\s+memory|retry|retrying|upstream|downstream|failed\s+to\s+reach|econnreset|econnrefused|reset\s+by\s+peer|dropped|saturation)\b/i;

const TIMELINE_DISCLAIMER =
  'Chronological ordering alone does not prove causation. Relationships marked "Temporal only" are hypotheses based on proximity and require trace IDs, source code, or infrastructure metrics to confirm.';

function toCategory(level: LogLevel): SeverityCategory {
  if (level === 'CRITICAL' || level === 'FATAL') return 'critical';
  if (level === 'ERROR') return 'error';
  if (level === 'WARNING') return 'warning';
  if (level === 'INFO' || level === 'DEBUG') return 'healthy';
  return 'unknown';
}

function isProblem(level: LogLevel): boolean {
  return level === 'WARNING' || level === 'ERROR' || level === 'CRITICAL' || level === 'FATAL';
}

function isFailure(level: LogLevel): boolean {
  return level === 'ERROR' || level === 'CRITICAL' || level === 'FATAL';
}

function normalizeTimestampMs(entry: ParsedLogEntry): number | null {
  if (typeof entry.timestampMs === 'number' && Number.isFinite(entry.timestampMs)) {
    return entry.timestampMs;
  }
  if (!entry.timestamp) return null;
  const parsed = Date.parse(entry.timestamp);
  if (!Number.isNaN(parsed)) return parsed;
  // Fallback for common epoch-second / epoch-ms numeric strings
  if (/^\d{10}$/.test(entry.timestamp.trim())) {
    return Number(entry.timestamp.trim()) * 1000;
  }
  if (/^\d{13}$/.test(entry.timestamp.trim())) {
    return Number(entry.timestamp.trim());
  }
  return null;
}

export function formatDurationMs(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms) || ms < 0) return 'Unknown span';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const totalSec = ms / 1000;
  if (totalSec < 60) return `${totalSec.toFixed(totalSec < 10 ? 1 : 0)}s`;
  const mins = Math.floor(totalSec / 60);
  const remSec = Math.round(totalSec % 60);
  if (mins < 60) return remSec > 0 ? `${mins}m ${remSec}s` : `${mins}m`;
  const hours = Math.floor(mins / 60);
  const remMin = mins % 60;
  return remMin > 0 ? `${hours}h ${remMin}m` : `${hours}h`;
}

function shortenMessage(msg: string, max = 96): string {
  const clean = msg.replace(/\s+/g, ' ').trim();
  if (clean.length <= max) return clean;
  return `${clean.slice(0, max - 1)}…`;
}

function entryInAnomalyBucket(entry: ParsedLogEntry, anomaly: AnomalySpike): boolean {
  if (!anomaly.isAnomaly) return false;
  const startMs = Date.parse(anomaly.startTime);
  const endMs = Date.parse(anomaly.endTime);
  const entryMs = normalizeTimestampMs(entry);
  if (!Number.isNaN(startMs) && !Number.isNaN(endMs) && entryMs !== null) {
    return entryMs >= startMs && entryMs <= endMs;
  }
  const lineStart = anomaly.startTime.match(/^Line\s+(\d+)$/i);
  const lineEnd = anomaly.endTime.match(/^Line\s+(\d+)$/i);
  if (lineStart && lineEnd) {
    return entry.lineNumber >= Number(lineStart[1]) && entry.lineNumber <= Number(lineEnd[1]);
  }
  return false;
}

interface InternalEntry {
  entry: ParsedLogEntry;
  timestampMs: number | null;
  timestampUtc: string | null;
  isOutOfOrder: boolean;
}

/**
 * Reconstructs a chronological, evidence-backed incident timeline directly from
 * parsed log entries without fabricating timestamps, metadata, or causal proof.
 */
export function reconstructIncidentTimeline(
  entries: ParsedLogEntry[],
  anomalies: AnomalySpike[] = [],
  options: { maxGroupedEvents?: number } = {}
): ReconstructedTimeline {
  const maxGroupedEvents = options.maxGroupedEvents ?? 220;
  const generatedAt = new Date().toISOString();

  if (entries.length === 0) {
    return {
      generatedAt,
      disclaimer: TIMELINE_DISCLAIMER,
      timestampStats: {
        totalEntries: 0,
        normalizedCount: 0,
        missingCount: 0,
        outOfOrderCount: 0,
        coveragePercent: 0,
        spanStartUtc: null,
        spanEndUtc: null,
        spanDurationMs: null,
        spanLabel: 'No entries',
      },
      earliestWarning: null,
      earliestFailure: null,
      peakCritical: null,
      events: [],
      totalEventCount: 0,
      groupedFromEntryCount: 0,
      relationships: [],
      cascades: [],
      dataQualityGaps: [],
    };
  }

  // Step 1: Extract, normalize timestamps, and detect out-of-order entries in raw file order
  let maxSeenMs: number | null = null;
  let outOfOrderCount = 0;
  const missingTimestampLines: number[] = [];
  const outOfOrderLines: number[] = [];
  const unknownServiceLines: number[] = [];
  const failureEntriesWithoutTraceLines: number[] = [];
  let failureEntryTotal = 0;

  const normalizedTimed: InternalEntry[] = [];
  const normalizedUntimed: InternalEntry[] = [];

  for (const entry of entries) {
    const ms = normalizeTimestampMs(entry);
    const utc = ms !== null ? new Date(ms).toISOString() : null;
    let isOutOfOrder = false;

    if (entry.service === 'unknown' || entry.serviceSource === 'missing') {
      unknownServiceLines.push(entry.lineNumber);
    }
    if (isFailure(entry.level)) {
      failureEntryTotal += 1;
      if (!entry.traceId) {
        failureEntriesWithoutTraceLines.push(entry.lineNumber);
      }
    }

    if (ms === null) {
      missingTimestampLines.push(entry.lineNumber);
      normalizedUntimed.push({ entry, timestampMs: null, timestampUtc: null, isOutOfOrder: false });
    } else {
      if (maxSeenMs !== null && ms < maxSeenMs) {
        isOutOfOrder = true;
        outOfOrderCount += 1;
        outOfOrderLines.push(entry.lineNumber);
      } else {
        maxSeenMs = ms;
      }
      normalizedTimed.push({ entry, timestampMs: ms, timestampUtc: utc, isOutOfOrder });
    }
  }

  // Sort timed entries strictly by normalized UTC ms, breaking ties by source line number
  normalizedTimed.sort((a, b) => {
    const diff = (a.timestampMs ?? 0) - (b.timestampMs ?? 0);
    return diff !== 0 ? diff : a.entry.lineNumber - b.entry.lineNumber;
  });

  // Untimed entries stay in original file order and are clearly appended so we never fabricate timestamps
  normalizedUntimed.sort((a, b) => a.entry.lineNumber - b.entry.lineNumber);

  const orderedEntries: InternalEntry[] = [...normalizedTimed, ...normalizedUntimed];

  const normalizedCount = normalizedTimed.length;
  const missingCount = normalizedUntimed.length;
  const spanStartMs = normalizedTimed[0]?.timestampMs ?? null;
  const spanEndMs = normalizedTimed[normalizedTimed.length - 1]?.timestampMs ?? null;
  const spanDurationMs =
    spanStartMs !== null && spanEndMs !== null ? Math.max(0, spanEndMs - spanStartMs) : null;

  const timestampStats: TimelineTimestampStats = {
    totalEntries: entries.length,
    normalizedCount,
    missingCount,
    outOfOrderCount,
    coveragePercent: Number(((normalizedCount / Math.max(1, entries.length)) * 100).toFixed(1)),
    spanStartUtc: spanStartMs !== null ? new Date(spanStartMs).toISOString() : null,
    spanEndUtc: spanEndMs !== null ? new Date(spanEndMs).toISOString() : null,
    spanDurationMs,
    spanLabel:
      spanDurationMs !== null
        ? spanDurationMs === 0
          ? 'Single instant (<1ms)'
          : formatDurationMs(spanDurationMs)
        : 'No timestamps',
  };

  // Step 2: Group related events while preserving every single original log line
  interface TempGroup {
    items: InternalEntry[];
    reason: TimelineEventNode['groupReason'];
    dominantLevel: LogLevel;
    keyTraceId: string | null;
    keyService: string;
    keyTemplate: string;
  }

  const groups: TempGroup[] = [];
  const activeTraceGroup = new Map<string, TempGroup>();

  for (const item of orderedEntries) {
    const { entry, timestampMs } = item;
    const isUntimed = timestampMs === null;
    const prev = groups[groups.length - 1];
    const template = entry.normalizedMessage || entry.message;

    // Group A: Same traceId + same service + same severity within 30s (never mix timed & untimed)
    if (entry.traceId && !isUntimed) {
      const traceKey = `${entry.traceId}|${entry.service}|${entry.level}`;
      const existingTrace = activeTraceGroup.get(traceKey);
      if (existingTrace) {
        const lastMs = existingTrace.items[existingTrace.items.length - 1]?.timestampMs;
        if (lastMs !== null && timestampMs - lastMs <= 30_000) {
          existingTrace.items.push(item);
          existingTrace.reason = 'same-trace';
          continue;
        }
      }
    }

    // Group B: Consecutive recurring identical pattern in same service & severity within 15s
    if (prev && prev.items.length < 40) {
      const prevLast = prev.items[prev.items.length - 1];
      const bothUntimed = isUntimed && prevLast.timestampMs === null;
      const withinWindow =
        bothUntimed ||
        (timestampMs !== null &&
          prevLast.timestampMs !== null &&
          timestampMs - prevLast.timestampMs <= 15_000);

      const sameTemplate =
        prev.keyService === entry.service &&
        prev.dominantLevel === entry.level &&
        prev.keyTemplate === template;

      const sameHealthyBurst =
        !isProblem(entry.level) &&
        !isProblem(prev.dominantLevel) &&
        prev.keyService === entry.service &&
        !entry.traceId &&
        !prev.keyTraceId &&
        withinWindow &&
        prev.items.length < 20;

      if ((sameTemplate && withinWindow) || (sameHealthyBurst && !RECOVERY_RE.test(entry.message))) {
        prev.items.push(item);
        prev.reason = sameTemplate
          ? isProblem(entry.level)
            ? 'recurring-pattern'
            : 'healthy-burst'
          : 'healthy-burst';
        if (LEVEL_RANK[entry.level] > LEVEL_RANK[prev.dominantLevel]) {
          prev.dominantLevel = entry.level;
        }
        continue;
      }
    }

    const fresh: TempGroup = {
      items: [item],
      reason: 'single',
      dominantLevel: entry.level,
      keyTraceId: entry.traceId,
      keyService: entry.service,
      keyTemplate: template,
    };
    groups.push(fresh);
    if (entry.traceId && !isUntimed) {
      activeTraceGroup.set(`${entry.traceId}|${entry.service}|${entry.level}`, fresh);
    }
  }

  // Keep ALL problem/recovery/anomaly groups if compaction is needed on huge logs
  const activeAnomalies = anomalies.filter((a) => a.isAnomaly);
  let workingGroups = groups;
  let isCompacted = false;
  let omittedHealthyEntryCount = 0;

  if (groups.length > maxGroupedEvents) {
    const keep: TempGroup[] = [];
    for (const g of groups) {
      const important =
        isProblem(g.dominantLevel) ||
        g.items.some(
          (i) =>
            Boolean(i.entry.stackTrace) ||
            RECOVERY_RE.test(i.entry.message) ||
            activeAnomalies.some((a) => entryInAnomalyBucket(i.entry, a))
        );
      if (important) {
        keep.push(g);
      } else {
        omittedHealthyEntryCount += g.items.length;
      }
    }

    if (keep.length < maxGroupedEvents) {
      // Fill remaining slots with evenly spaced context groups
      const healthyOnly = groups.filter((g) => !keep.includes(g));
      const budget = maxGroupedEvents - keep.length;
      const step = Math.max(1, Math.ceil(healthyOnly.length / Math.max(1, budget)));
      const sampledHealthy = healthyOnly.filter((_, idx) => idx % step === 0).slice(0, budget);
      for (const s of sampledHealthy) omittedHealthyEntryCount -= s.items.length;
      const mergedSet = new Set([...keep, ...sampledHealthy]);
      workingGroups = groups.filter((g) => mergedSet.has(g));
    } else {
      workingGroups = keep;
    }
    isCompacted = omittedHealthyEntryCount > 0;
  }

  // Step 3: Build TimelineEventNode objects with highlights & importance scoring
  let earliestWarningEvent: TimelineEventNode | null = null;
  let earliestFailureEvent: TimelineEventNode | null = null;
  let peakCriticalEvent: TimelineEventNode | null = null;

  const events: TimelineEventNode[] = workingGroups.map((g, idx) => {
    const first = g.items[0];
    const last = g.items[g.items.length - 1];
    const originalEntries = g.items.map((i) => i.entry);
    const servicesInvolved = Array.from(new Set(originalEntries.map((e) => e.service)));
    const traceIds = Array.from(
      new Set(originalEntries.map((e) => e.traceId).filter((t): t is string => Boolean(t)))
    );
    const errorCodes = Array.from(
      new Set(originalEntries.map((e) => e.errorCode).filter((c): c is string => Boolean(c)))
    );
    const hasStackTrace = originalEntries.some((e) => Boolean(e.stackTrace));
    const hasMissingTimestamp = first.timestampMs === null;
    const isOutOfOrder = g.items.some((i) => i.isOutOfOrder);
    const isAnomalySpike = originalEntries.some((e) =>
      activeAnomalies.some((a) => entryInAnomalyBucket(e, a))
    );
    const isRecovery = originalEntries.some((e) => RECOVERY_RE.test(e.message));

    const prevNodeTime =
      idx > 0 ? workingGroups[idx - 1].items[0].timestampMs : null;
    const deltaFromPrevMs =
      first.timestampMs !== null && prevNodeTime !== null
        ? Math.max(0, first.timestampMs - prevNodeTime)
        : null;

    const highlights: TimelineHighlightKind[] = [];
    if (hasMissingTimestamp) highlights.push('missing-timestamp');
    if (isOutOfOrder) highlights.push('out-of-order');
    if (hasStackTrace) highlights.push('stack-trace');
    if (isAnomalySpike && isFailure(g.dominantLevel)) highlights.push('anomaly-spike');
    if (isRecovery) highlights.push('recovery-signal');

    let importanceScore = LEVEL_RANK[g.dominantLevel] * 12;
    if (g.items.length >= 3 && isProblem(g.dominantLevel)) importanceScore += 12;
    if (hasStackTrace) importanceScore += 10;
    if (isAnomalySpike) importanceScore += 10;
    if (traceIds.length > 0 && isFailure(g.dominantLevel)) importanceScore += 8;

    const countLabel = g.items.length > 1 ? ` (×${g.items.length})` : '';
    const title =
      g.reason === 'healthy-burst' && g.items.length > 1
        ? `${g.keyService}: ${g.items.length} routine events`
        : `${shortenMessage(first.entry.message, 84)}${countLabel}`;

    const summary =
      g.reason === 'recurring-pattern'
        ? `${g.items.length} matching ${g.dominantLevel} events in ${g.keyService}${
            first.timestampMs !== null && last.timestampMs !== null && last.timestampMs > first.timestampMs
              ? ` over ${formatDurationMs(last.timestampMs - first.timestampMs)}`
              : ''
          }.`
        : g.reason === 'same-trace'
          ? `${g.items.length} events sharing trace ${traceIds[0]} in ${g.keyService}.`
          : g.reason === 'healthy-burst'
            ? `${g.items.length} routine ${g.dominantLevel} log entries grouped to reduce timeline noise.`
            : first.entry.message;

    return {
      id: `tl-${idx + 1}`,
      order: idx + 1,
      timestampUtc: first.timestampUtc,
      endTimestampUtc: last.timestampUtc,
      timestampMs: first.timestampMs,
      endTimestampMs: last.timestampMs,
      deltaFromPrevMs,
      hasMissingTimestamp,
      isOutOfOrder,
      level: g.dominantLevel,
      severityCategory: toCategory(g.dominantLevel),
      service: g.keyService,
      servicesInvolved,
      title,
      summary,
      groupReason: g.reason,
      entryCount: originalEntries.length,
      lineNumbers: originalEntries.map((e) => e.lineNumber),
      firstLineNumber: Math.min(...originalEntries.map((e) => e.lineNumber)),
      lastLineNumber: Math.max(...originalEntries.map((e) => e.lineNumber)),
      traceIds,
      errorCodes,
      hasStackTrace,
      highlights,
      importanceScore: Math.min(100, importanceScore),
      originalEntries,
    };
  });

  // Identify earliest warning, earliest failure, and peak critical onset
  for (const ev of events) {
    if (!earliestWarningEvent && ev.level === 'WARNING') {
      earliestWarningEvent = ev;
      ev.highlights.unshift('earliest-warning');
      ev.importanceScore = Math.min(100, Math.max(ev.importanceScore, 78));
      ev.importanceReason = 'Earliest warning signal detected in the timeline.';
    }
    if (!earliestFailureEvent && isFailure(ev.level)) {
      earliestFailureEvent = ev;
      ev.highlights.unshift('earliest-failure');
      ev.importanceScore = Math.min(100, Math.max(ev.importanceScore, 92));
      ev.importanceReason = 'Earliest ERROR/CRITICAL/FATAL failure observed.';
    }
    if (!peakCriticalEvent && (ev.level === 'CRITICAL' || ev.level === 'FATAL')) {
      peakCriticalEvent = ev;
      ev.highlights.unshift('critical-onset');
      ev.importanceScore = 100;
      ev.importanceReason = `First ${ev.level} event recorded in the incident.`;
    }
  }

  // Step 4: Build evidence-backed relationships between timeline events
  const relationships: TimelineRelationship[] = [];
  const problemEvents = events.filter((e) => isProblem(e.level));
  const seenEdgePairs = new Set<string>();

  const addRel = (rel: Omit<TimelineRelationship, 'id'>) => {
    const key = `${rel.sourceEventId}->${rel.targetEventId}`;
    if (seenEdgePairs.has(key) || rel.sourceEventId === rel.targetEventId) return;
    seenEdgePairs.add(key);
    relationships.push({ id: `rel-${relationships.length + 1}`, ...rel });
  };

  for (let i = 0; i < problemEvents.length; i++) {
    const src = problemEvents[i];
    for (let j = i + 1; j < problemEvents.length; j++) {
      const dst = problemEvents[j];
      const deltaMs =
        src.timestampMs !== null && dst.timestampMs !== null
          ? Math.max(0, dst.timestampMs - src.timestampMs)
          : null;

      if (deltaMs !== null && deltaMs > 180_000) break;

      const sharedTrace = src.traceIds.find((t) => dst.traceIds.includes(t));
      const sharedCode = src.errorCodes.find((c) => dst.errorCodes.includes(c));
      const sameService = src.service === dst.service;
      const differentService = src.service !== dst.service && src.service !== 'unknown' && dst.service !== 'unknown';

      let evidenceTier: TimelineEvidenceTier | null = null;
      let isStrongEvidence = false;
      let label = '';
      let rationale = '';

      if (sharedTrace) {
        evidenceTier = 'shared-trace';
        isStrongEvidence = true;
        label = `Shared trace ${sharedTrace}`;
        rationale = `Both events carry identical trace ID "${sharedTrace}" (${src.service} → ${dst.service}${
          deltaMs !== null ? `, +${formatDurationMs(deltaMs)}` : ''
        }).`;
      } else if (sharedCode) {
        evidenceTier = 'shared-error-code';
        isStrongEvidence = true;
        label = `Error code ${sharedCode}`;
        rationale = `Both events report the same error code "${sharedCode}"${
          deltaMs !== null ? ` within ${formatDurationMs(deltaMs)}` : ''
        }.`;
      } else if (
        sameService &&
        (deltaMs === null ? dst.order - src.order <= 3 : deltaMs <= 45_000) &&
        LEVEL_RANK[dst.level] >= LEVEL_RANK[src.level]
      ) {
        evidenceTier = 'same-service-sequence';
        isStrongEvidence = false;
        label = `Same service (${src.service})`;
        rationale = `Sequential ${src.service} events escalating from ${src.level} to ${dst.level}${
          deltaMs !== null ? ` over ${formatDurationMs(deltaMs)}` : ''
        }. Order alone does not prove causation.`;
      } else if (
        differentService &&
        ((deltaMs !== null && deltaMs <= 30_000) || (deltaMs === null && dst.order - src.order === 1)) &&
        (PROPAGATION_HINT_RE.test(src.summary) || PROPAGATION_HINT_RE.test(dst.summary))
      ) {
        evidenceTier = 'temporal-proximity';
        isStrongEvidence = false;
        label = deltaMs !== null ? `Temporal only (+${formatDurationMs(deltaMs)})` : 'Temporal sequence';
        rationale = `Cross-service proximity (${src.service} → ${dst.service}) without a shared trace ID or error code. Chronological order alone does not prove causation.`;
      }

      if (evidenceTier) {
        addRel({
          sourceEventId: src.id,
          targetEventId: dst.id,
          sourceLineNumber: src.firstLineNumber,
          targetLineNumber: dst.firstLineNumber,
          evidenceTier,
          isStrongEvidence,
          label,
          deltaMs,
          rationale,
        });
        // Keep graph readable: link at most 2 outgoing edges per node
        const outgoingCount = relationships.filter((r) => r.sourceEventId === src.id).length;
        if (outgoingCount >= 2) break;
      }
    }
  }

  // Step 5: Reconstruct potential cascading failures across distinct services
  const cascades: TimelineCascadeChain[] = [];
  const usedInCascade = new Set<string>();
  const relBySource = new Map<string, TimelineRelationship[]>();
  for (const r of relationships) {
    const list = relBySource.get(r.sourceEventId) ?? [];
    list.push(r);
    relBySource.set(r.sourceEventId, list);
  }
  const eventById = new Map(events.map((e) => [e.id, e]));

  for (const seed of problemEvents) {
    if (usedInCascade.has(seed.id)) continue;
    const steps: TimelineCascadeStep[] = [
      {
        eventId: seed.id,
        lineNumber: seed.firstLineNumber,
        timestampUtc: seed.timestampUtc,
        service: seed.service,
        level: seed.level,
        summary: shortenMessage(seed.summary, 110),
        deltaMsFromPrev: null,
        linkEvidence: 'origin',
      },
    ];
    const visitedServices = new Set<string>([seed.service]);
    const visitedIds = new Set<string>([seed.id]);
    let strongLinks = 0;
    let totalLinks = 0;
    let current = seed;

    while (steps.length < 6) {
      const candidates = (relBySource.get(current.id) ?? []).filter((r) => {
        const target = eventById.get(r.targetEventId);
        if (!target || visitedIds.has(target.id)) return false;
        // Prefer cross-service hops or clear severity escalation
        return (
          target.service !== current.service ||
          LEVEL_RANK[target.level] > LEVEL_RANK[current.level]
        );
      });
      if (candidates.length === 0) break;

      // Prefer strong evidence (trace/error code), then earliest timestamp
      candidates.sort(
        (a, b) =>
          Number(b.isStrongEvidence) - Number(a.isStrongEvidence) ||
          (a.deltaMs ?? Number.MAX_SAFE_INTEGER) - (b.deltaMs ?? Number.MAX_SAFE_INTEGER)
      );
      const chosen = candidates[0];
      const next = eventById.get(chosen.targetEventId);
      if (!next) break;

      totalLinks += 1;
      if (chosen.isStrongEvidence) strongLinks += 1;
      visitedServices.add(next.service);
      visitedIds.add(next.id);
      steps.push({
        eventId: next.id,
        lineNumber: next.firstLineNumber,
        timestampUtc: next.timestampUtc,
        service: next.service,
        level: next.level,
        summary: shortenMessage(next.summary, 110),
        deltaMsFromPrev: chosen.deltaMs,
        linkEvidence: chosen.evidenceTier,
      });
      current = next;
    }

    const distinctKnownServices = Array.from(visitedServices).filter((s) => s !== 'unknown');
    const escalates = steps.some((s, idx) => idx > 0 && LEVEL_RANK[s.level] >= LEVEL_RANK[steps[0].level]);

    if (steps.length >= 2 && (distinctKnownServices.length >= 2 || (steps.length >= 2 && escalates && strongLinks >= 1))) {
      for (const s of steps) usedInCascade.add(s.eventId);

      // Mark highlights on origin & downstream impact nodes
      const originNode = eventById.get(steps[0].eventId);
      if (originNode && !originNode.highlights.includes('cascade-origin')) {
        originNode.highlights.push('cascade-origin');
        originNode.importanceScore = Math.min(100, Math.max(originNode.importanceScore, 88));
        if (!originNode.importanceReason) {
          originNode.importanceReason = 'First event in a potential cascading failure sequence.';
        }
      }
      const lastNode = eventById.get(steps[steps.length - 1].eventId);
      if (lastNode && !lastNode.highlights.includes('cascade-impact')) {
        lastNode.highlights.push('cascade-impact');
        lastNode.importanceScore = Math.min(100, Math.max(lastNode.importanceScore, 82));
      }

      const startMs = originNode?.timestampMs ?? null;
      const endMs = lastNode?.timestampMs ?? null;
      const totalSpanMs =
        startMs !== null && endMs !== null ? Math.max(0, endMs - startMs) : null;

      const evidenceStrength: TimelineCascadeChain['evidenceStrength'] =
        strongLinks === totalLinks && totalLinks > 0
          ? 'strong'
          : strongLinks > 0
            ? 'moderate'
            : 'hypothesis';

      const serviceChain = Array.from(visitedServices).join(' → ');
      cascades.push({
        id: `cascade-${cascades.length + 1}`,
        title: `Potential cascade: ${serviceChain}`,
        evidenceStrength,
        services: Array.from(visitedServices),
        totalSpanMs,
        steps,
        explanation:
          evidenceStrength === 'strong'
            ? `Linked across ${steps.length} events by shared trace IDs or error codes${
                totalSpanMs !== null ? ` over ${formatDurationMs(totalSpanMs)}` : ''
              }. Verify upstream dependency logic before confirming root cause.`
            : evidenceStrength === 'moderate'
              ? `Partially linked by shared trace IDs/error codes and close timing${
                  totalSpanMs !== null ? ` (${formatDurationMs(totalSpanMs)})` : ''
                }. Chronological hops without shared IDs remain hypotheses.`
              : `Observed ${steps.length} escalating events in tight succession${
                  totalSpanMs !== null ? ` (${formatDurationMs(totalSpanMs)})` : ''
                } without shared trace IDs. Treated as a hypothesis — order alone does not prove causation.`,
      });
      if (cascades.length >= 4) break;
    }
  }

  // Step 6: Build honest data quality & correlation gap report
  const dataQualityGaps: TimelineDataQualityGap[] = [];

  if (missingCount > 0) {
    const pct = ((missingCount / entries.length) * 100).toFixed(1);
    dataQualityGaps.push({
      id: 'gap-missing-timestamps',
      severity: missingCount === entries.length || missingCount / entries.length >= 0.25 ? 'high' : 'warning',
      title: `${missingCount.toLocaleString()} log entr${missingCount === 1 ? 'y lacks' : 'ies lack'} timestamps (${pct}%)`,
      detail:
        'Untimed entries cannot be reliably ordered against timestamped services and are appended separately in file order without fabricated times.',
      affectedCount: missingCount,
      sampleLines: missingTimestampLines.slice(0, 6),
    });
  }

  if (outOfOrderCount > 0) {
    dataQualityGaps.push({
      id: 'gap-out-of-order',
      severity: 'warning',
      title: `${outOfOrderCount.toLocaleString()} out-of-order timestamp${outOfOrderCount === 1 ? '' : 's'} detected`,
      detail:
        'Some entries appeared earlier in time than previous lines (possible clock skew, multi-pod log aggregation, or buffered flushing). The timeline re-sorted them by normalized UTC time.',
      affectedCount: outOfOrderCount,
      sampleLines: outOfOrderLines.slice(0, 6),
    });
  }

  if (failureEntryTotal > 0 && failureEntriesWithoutTraceLines.length > 0) {
    const pct = Math.round((failureEntriesWithoutTraceLines.length / failureEntryTotal) * 100);
    if (pct >= 20) {
      dataQualityGaps.push({
        id: 'gap-missing-trace-ids',
        severity: pct >= 70 ? 'high' : 'warning',
        title: `${pct}% of failure entries lack a trace or request ID`,
        detail:
          'Without shared trace_id / request_id fields, cross-service relationships rely on timing proximity alone and cannot confirm request propagation.',
        affectedCount: failureEntriesWithoutTraceLines.length,
        sampleLines: failureEntriesWithoutTraceLines.slice(0, 6),
      });
    }
  }

  if (unknownServiceLines.length > 0) {
    dataQualityGaps.push({
      id: 'gap-unknown-service',
      severity: unknownServiceLines.length / entries.length >= 0.5 ? 'warning' : 'info',
      title: `${unknownServiceLines.length.toLocaleString()} entr${unknownServiceLines.length === 1 ? 'y has' : 'ies have'} no explicit service name`,
      detail:
        'Cascade detection across services is limited for lines recorded as "unknown". Add structured service metadata to improve reconstruction accuracy.',
      affectedCount: unknownServiceLines.length,
      sampleLines: unknownServiceLines.slice(0, 6),
    });
  }

  if (problemEvents.length >= 2 && relationships.length > 0 && relationships.every((r) => !r.isStrongEvidence)) {
    dataQualityGaps.push({
      id: 'gap-weak-correlation',
      severity: 'info',
      title: 'All event relationships are temporal or same-service only',
      detail:
        'No shared trace IDs or matching error codes connect distinct failure events. Treat cross-service links as investigative leads rather than confirmed causation.',
      affectedCount: relationships.length,
      sampleLines: relationships.slice(0, 6).map((r) => r.sourceLineNumber),
    });
  }

  if (isCompacted) {
    dataQualityGaps.push({
      id: 'gap-compacted-healthy',
      severity: 'info',
      title: `${omittedHealthyEntryCount.toLocaleString()} routine INFO/DEBUG entries omitted from timeline view`,
      detail:
        'All warning, error, critical, fatal, stack-trace, and anomaly events remain preserved. Use Log Explorer to browse the full raw log stream.',
      affectedCount: omittedHealthyEntryCount,
      sampleLines: [],
    });
  }

  const toMilestone = (ev: TimelineEventNode | null): TimelineMilestoneRef | null => {
    if (!ev) return null;
    return {
      eventId: ev.id,
      lineNumber: ev.firstLineNumber,
      timestampUtc: ev.timestampUtc,
      level: ev.level,
      service: ev.service,
      message: shortenMessage(ev.originalEntries[0]?.message ?? ev.summary, 140),
    };
  };

  return {
    generatedAt,
    disclaimer: TIMELINE_DISCLAIMER,
    timestampStats,
    earliestWarning: toMilestone(earliestWarningEvent),
    earliestFailure: toMilestone(earliestFailureEvent),
    peakCritical: toMilestone(peakCriticalEvent),
    events,
    totalEventCount: events.length,
    groupedFromEntryCount: entries.length,
    relationships,
    cascades,
    dataQualityGaps,
    ...(isCompacted ? { isCompacted: true, omittedHealthyEntryCount } : {}),
  };
}

/**
 * Neutralizes spreadsheet formula injection (OWASP CSV guidance) before quoting.
 */
function escapeCsvCell(value: unknown): string {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]|^\s+[=+\-@]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

export function formatTimelineAsJson(
  timeline: ReconstructedTimeline,
  fileName: string
): string {
  return JSON.stringify(
    {
      exportedFrom: 'LogSense AI — Incident Timeline Reconstruction',
      fileName,
      generatedAt: timeline.generatedAt,
      disclaimer: timeline.disclaimer,
      timestampStats: timeline.timestampStats,
      earliestWarning: timeline.earliestWarning,
      earliestFailure: timeline.earliestFailure,
      peakCritical: timeline.peakCritical,
      cascades: timeline.cascades,
      relationships: timeline.relationships,
      dataQualityGaps: timeline.dataQualityGaps,
      events: timeline.events.map((e) => ({
        id: e.id,
        order: e.order,
        timestampUtc: e.timestampUtc,
        endTimestampUtc: e.endTimestampUtc,
        deltaFromPrevMs: e.deltaFromPrevMs,
        hasMissingTimestamp: e.hasMissingTimestamp,
        isOutOfOrder: e.isOutOfOrder,
        level: e.level,
        service: e.service,
        title: e.title,
        summary: e.summary,
        groupReason: e.groupReason,
        entryCount: e.entryCount,
        lineNumbers: e.lineNumbers,
        traceIds: e.traceIds,
        errorCodes: e.errorCodes,
        highlights: e.highlights,
        importanceScore: e.importanceScore,
        rawLines: e.originalEntries.map((raw) => ({
          lineNumber: raw.lineNumber,
          timestamp: raw.timestamp,
          level: raw.level,
          service: raw.service,
          message: raw.message,
          raw: raw.raw,
        })),
      })),
    },
    null,
    2
  );
}

export function formatTimelineAsCsv(
  timeline: ReconstructedTimeline,
  fileName: string
): string {
  const headers = [
    'Order',
    'EventID',
    'TimestampUTC',
    'EndTimestampUTC',
    'DeltaFromPrevMs',
    'Level',
    'Service',
    'EntryCount',
    'LineNumbers',
    'GroupReason',
    'Highlights',
    'ImportanceScore',
    'TraceIDs',
    'ErrorCodes',
    'Summary',
    'MissingTimestamp',
    'OutOfOrder',
    'SourceFile',
  ];
  const rows = [headers.map(escapeCsvCell).join(',')];

  for (const ev of timeline.events) {
    rows.push(
      [
        ev.order,
        ev.id,
        ev.timestampUtc ?? '',
        ev.endTimestampUtc ?? '',
        ev.deltaFromPrevMs ?? '',
        ev.level,
        ev.service,
        ev.entryCount,
        ev.lineNumbers.join(';'),
        ev.groupReason,
        ev.highlights.join(';'),
        ev.importanceScore,
        ev.traceIds.join(';'),
        ev.errorCodes.join(';'),
        ev.summary,
        ev.hasMissingTimestamp ? 'true' : 'false',
        ev.isOutOfOrder ? 'true' : 'false',
        fileName,
      ]
        .map(escapeCsvCell)
        .join(',')
    );
  }
  return rows.join('\n');
}

export function formatTimelineAsMarkdown(
  timeline: ReconstructedTimeline,
  fileName: string
): string {
  const lines: string[] = [
    `# Incident Timeline Reconstruction — ${fileName}`,
    `Generated: ${timeline.generatedAt}`,
    `Coverage: ${timeline.timestampStats.coveragePercent}% timestamped (${timeline.timestampStats.normalizedCount}/${timeline.timestampStats.totalEntries} entries) · Span: ${timeline.timestampStats.spanLabel} · Out-of-order: ${timeline.timestampStats.outOfOrderCount}`,
    '',
    `> ${timeline.disclaimer}`,
    '',
    '## Key Milestones',
    `- **Earliest warning:** ${
      timeline.earliestWarning
        ? `L${timeline.earliestWarning.lineNumber} (${timeline.earliestWarning.service}) @ ${timeline.earliestWarning.timestampUtc ?? 'no timestamp'} — ${timeline.earliestWarning.message}`
        : 'None observed'
    }`,
    `- **Earliest failure:** ${
      timeline.earliestFailure
        ? `L${timeline.earliestFailure.lineNumber} [${timeline.earliestFailure.level}] (${timeline.earliestFailure.service}) @ ${timeline.earliestFailure.timestampUtc ?? 'no timestamp'} — ${timeline.earliestFailure.message}`
        : 'None observed'
    }`,
    `- **First critical/fatal:** ${
      timeline.peakCritical
        ? `L${timeline.peakCritical.lineNumber} [${timeline.peakCritical.level}] (${timeline.peakCritical.service}) @ ${timeline.peakCritical.timestampUtc ?? 'no timestamp'} — ${timeline.peakCritical.message}`
        : 'None observed'
    }`,
  ];

  if (timeline.cascades.length > 0) {
    lines.push('', '## Potential Cascading Failures');
    for (const c of timeline.cascades) {
      lines.push(`### ${c.title} (${c.evidenceStrength})`);
      lines.push(c.explanation);
      for (const s of c.steps) {
        lines.push(
          `  - L${s.lineNumber} [${s.level}] (${s.service}) @ ${s.timestampUtc ?? 'no timestamp'}${
            s.deltaMsFromPrev !== null ? ` (+${formatDurationMs(s.deltaMsFromPrev)}, ${s.linkEvidence})` : ''
          }: ${s.summary}`
        );
      }
    }
  }

  if (timeline.dataQualityGaps.length > 0) {
    lines.push('', '## Data Quality & Correlation Gaps');
    for (const g of timeline.dataQualityGaps) {
      lines.push(`- **[${g.severity.toUpperCase()}] ${g.title}**: ${g.detail}`);
    }
  }

  lines.push('', '## Chronological Events');
  for (const ev of timeline.events) {
    const tags = ev.highlights.length > 0 ? ` [${ev.highlights.join(', ')}]` : '';
    const lineRange =
      ev.entryCount > 1 ? `L${ev.firstLineNumber}–L${ev.lastLineNumber} (×${ev.entryCount})` : `L${ev.firstLineNumber}`;
    lines.push(
      `- **${ev.timestampUtc ?? 'NO_TIMESTAMP'}** · ${lineRange} · **${ev.level}** (${ev.service})${tags} — ${ev.summary}`
    );
  }

  return lines.join('\n');
}
