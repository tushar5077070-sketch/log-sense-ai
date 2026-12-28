import type {
  AnomalySpike,
  CausalityEdge,
  CausalityGraph,
  CausalityNode,
  CorrelationChain,
  DuplicateSummary,
  ErrorCluster,
  LogLevel,
  ParsedLogEntry,
  PrecedingEvent,
  TimeSeriesBucket,
} from '../../src/types/logsense.ts';

const LEVEL_PRIORITY: Record<LogLevel, number> = {
  FATAL: 6,
  CRITICAL: 5,
  ERROR: 4,
  WARNING: 3,
  INFO: 2,
  DEBUG: 1,
  UNKNOWN: 0,
};

function tokenize(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9_<>]+/g, ' ')
    .split(/\s+/)
    .filter((t) => t.length >= 2 && t !== 'the' && t !== 'and' && t !== 'for');
}

/**
 * Computes TF-IDF weighted cosine similarity across normalized error templates
 * to merge semantically similar recurring errors into similarity groups.
 */
function computeCosineSimilarity(vecA: Map<string, number>, vecB: Map<string, number>): number {
  let dot = 0;
  let normA = 0;
  let normB = 0;

  for (const [term, val] of vecA.entries()) {
    normA += val * val;
    const other = vecB.get(term);
    if (other !== undefined) {
      dot += val * other;
    }
  }
  for (const val of vecB.values()) {
    normB += val * val;
  }

  if (normA === 0 || normB === 0) return 0;
  return dot / (Math.sqrt(normA) * Math.sqrt(normB));
}

function buildTfIdfVectors(templates: string[]): Array<Map<string, number>> {
  const docs = templates.map(tokenize);
  const docFreq = new Map<string, number>();

  for (const tokens of docs) {
    const unique = new Set(tokens);
    for (const token of unique) {
      docFreq.set(token, (docFreq.get(token) ?? 0) + 1);
    }
  }

  const totalDocs = Math.max(1, docs.length);
  return docs.map((tokens) => {
    const tf = new Map<string, number>();
    for (const token of tokens) {
      tf.set(token, (tf.get(token) ?? 0) + 1);
    }
    const vec = new Map<string, number>();
    for (const [token, count] of tf.entries()) {
      const df = docFreq.get(token) ?? 1;
      const idf = Math.log((totalDocs + 1) / (df + 1)) + 1;
      vec.set(token, (count / Math.max(1, tokens.length)) * idf);
    }
    return vec;
  });
}

function toSeverityCategory(level: LogLevel): 'critical' | 'error' | 'warning' {
  if (level === 'CRITICAL' || level === 'FATAL') return 'critical';
  if (level === 'ERROR') return 'error';
  return 'warning';
}

/**
 * Groups recurring WARNING / ERROR / CRITICAL / FATAL entries into clusters,
 * tracks exact duplicate occurrences vs templated recurring patterns, separates
 * warning/error/critical categories, and applies TF-IDF cosine similarity.
 */
export function clusterErrorPatterns(entries: ParsedLogEntry[]): ErrorCluster[] {
  const problemEntries = entries.filter(
    (e) =>
      e.level === 'WARNING' ||
      e.level === 'ERROR' ||
      e.level === 'CRITICAL' ||
      e.level === 'FATAL'
  );

  if (problemEntries.length === 0) return [];

  interface TempGroup {
    template: string;
    sampleMessage: string;
    level: LogLevel;
    count: number;
    firstSeen: string | null;
    firstSeenMs: number | null;
    lastSeen: string | null;
    lastSeenMs: number | null;
    services: Set<string>;
    sampleLines: number[];
    exactMessageCounts: Map<string, number>;
    hasStackTrace: boolean;
  }

  const groups = new Map<string, TempGroup>();

  for (const entry of problemEntries) {
    const key = entry.normalizedMessage || entry.message;
    const exactKey = entry.message.replace(/\s+/g, ' ').trim().toLowerCase();
    const existing = groups.get(key);
    if (!existing) {
      groups.set(key, {
        template: key,
        sampleMessage: entry.message,
        level: entry.level,
        count: 1,
        firstSeen: entry.timestamp,
        firstSeenMs: entry.timestampMs,
        lastSeen: entry.timestamp,
        lastSeenMs: entry.timestampMs,
        services: new Set([entry.service]),
        sampleLines: [entry.lineNumber],
        exactMessageCounts: new Map([[exactKey, 1]]),
        hasStackTrace: Boolean(entry.stackTrace),
      });
    } else {
      existing.count += 1;
      existing.exactMessageCounts.set(
        exactKey,
        (existing.exactMessageCounts.get(exactKey) ?? 0) + 1
      );
      if (LEVEL_PRIORITY[entry.level] > LEVEL_PRIORITY[existing.level]) {
        existing.level = entry.level;
      }
      if (entry.stackTrace) {
        existing.hasStackTrace = true;
      }
      if (entry.timestamp) {
        if (
          !existing.firstSeen ||
          (entry.timestampMs !== null &&
            existing.firstSeenMs !== null &&
            entry.timestampMs < existing.firstSeenMs)
        ) {
          existing.firstSeen = entry.timestamp;
          existing.firstSeenMs = entry.timestampMs;
        }
        if (
          !existing.lastSeen ||
          (entry.timestampMs !== null &&
            existing.lastSeenMs !== null &&
            entry.timestampMs > existing.lastSeenMs)
        ) {
          existing.lastSeen = entry.timestamp;
          existing.lastSeenMs = entry.timestampMs;
        }
      }
      existing.services.add(entry.service);
      if (existing.sampleLines.length < 12) {
        existing.sampleLines.push(entry.lineNumber);
      }
    }
  }

  const sortedGroups = Array.from(groups.values()).sort(
    (a, b) =>
      b.count - a.count || LEVEL_PRIORITY[b.level] - LEVEL_PRIORITY[a.level]
  );

  // Build TF-IDF vectors on up to top 120 templates to stay responsive on large logs
  const tfSlice = sortedGroups.slice(0, 120);
  const vectors = buildTfIdfVectors(tfSlice.map((g) => g.template));
  const similarityLabels = new Array<string>(sortedGroups.length);
  let groupCounter = 1;

  for (let i = 0; i < tfSlice.length; i++) {
    if (similarityLabels[i]) continue;
    const label = `Pattern Family ${groupCounter++}`;
    similarityLabels[i] = label;

    for (let j = i + 1; j < tfSlice.length; j++) {
      if (similarityLabels[j]) continue;
      const sim = computeCosineSimilarity(vectors[i], vectors[j]);
      if (sim >= 0.68) {
        similarityLabels[j] = label;
      }
    }
  }

  return sortedGroups.slice(0, 50).map((g, idx) => {
    let maxExactCount = 0;
    for (const cnt of g.exactMessageCounts.values()) {
      if (cnt > maxExactCount) maxExactCount = cnt;
    }
    const isExactDuplicate = maxExactCount >= 2;
    return {
      id: `cluster-${idx + 1}`,
      template: g.template,
      sampleMessage: g.sampleMessage,
      level: g.level,
      severityCategory: toSeverityCategory(g.level),
      count: g.count,
      percentage: Number(((g.count / problemEntries.length) * 100).toFixed(1)),
      firstSeen: g.firstSeen,
      lastSeen: g.lastSeen,
      services: Array.from(g.services),
      sampleLines: g.sampleLines,
      isRecurring: g.count >= 2,
      isExactDuplicate,
      exactDuplicateCount: isExactDuplicate ? maxExactCount : 0,
      uniqueMessageCount: g.exactMessageCounts.size,
      hasStackTrace: g.hasStackTrace,
      similarityGroup: similarityLabels[idx] ?? `Pattern Family ${groupCounter++}`,
    };
  });
}

/**
 * Summarizes exact duplicate failures vs recurring templated patterns across
 * WARNING, ERROR, CRITICAL, and FATAL log entries.
 */
export function summarizeDuplicates(
  entries: ParsedLogEntry[],
  clusters: ErrorCluster[]
): DuplicateSummary {
  const problemEntries = entries.filter(
    (e) =>
      e.level === 'WARNING' ||
      e.level === 'ERROR' ||
      e.level === 'CRITICAL' ||
      e.level === 'FATAL'
  );

  const exactCounts = new Map<string, number>();
  const uniqueTemplates = new Set<string>();
  for (const e of problemEntries) {
    uniqueTemplates.add(e.normalizedMessage || e.message);
    const exactKey = `${e.level}|${e.service}|${e.message.replace(/\s+/g, ' ').trim().toLowerCase()}`;
    exactCounts.set(exactKey, (exactCounts.get(exactKey) ?? 0) + 1);
  }

  let exactDuplicateEvents = 0;
  let exactDuplicateGroupCount = 0;
  for (const cnt of exactCounts.values()) {
    if (cnt >= 2) {
      exactDuplicateGroupCount += 1;
      exactDuplicateEvents += cnt - 1;
    }
  }

  return {
    totalFailureEvents: problemEntries.length,
    uniqueFailureTemplates: uniqueTemplates.size,
    recurringPatternCount: clusters.filter((c) => c.isRecurring).length,
    exactDuplicateEvents,
    exactDuplicateGroupCount,
  };
}

function computeMedian(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}

/**
 * Uses Z-score, Median Absolute Deviation (MAD), error-rate surge, and
 * critical-burst heuristics across time (or line-range) buckets to flag
 * abnormal surges in error/critical frequency.
 */
export function detectFrequencyAnomalies(
  timeSeries: TimeSeriesBucket[],
  entries: ParsedLogEntry[]
): AnomalySpike[] {
  if (timeSeries.length === 0) return [];

  const errorCounts = timeSeries.map((b) => b.errorCount + b.criticalCount);
  const mean = errorCounts.reduce((acc, v) => acc + v, 0) / Math.max(1, errorCounts.length);
  const variance =
    errorCounts.reduce((acc, v) => acc + (v - mean) ** 2, 0) / Math.max(1, errorCounts.length);
  const stdDev = Math.sqrt(variance);

  const median = computeMedian(errorCounts);
  const mad = computeMedian(errorCounts.map((v) => Math.abs(v - median)));

  const totalLogs = timeSeries.reduce((sum, b) => sum + b.totalCount, 0);
  const totalFails = errorCounts.reduce((sum, v) => sum + v, 0);
  const overallErrorRate = totalLogs > 0 ? (totalFails / totalLogs) * 100 : 0;

  return timeSeries.map((bucket) => {
    const combinedErrors = bucket.errorCount + bucket.criticalCount;
    const zScore = stdDev > 0 ? Number(((combinedErrors - mean) / stdDev).toFixed(2)) : 0;
    const modZScore = mad > 0 ? (0.6745 * (combinedErrors - median)) / mad : 0;
    const errorRatePercent =
      bucket.totalCount > 0
        ? Number(((combinedErrors / bucket.totalCount) * 100).toFixed(1))
        : 0;

    let anomalyReason: string | undefined;
    if (zScore >= 1.5 && combinedErrors >= 3) {
      anomalyReason = `Error count (${combinedErrors}) is ${zScore.toFixed(1)}σ above baseline mean (${mean.toFixed(1)})`;
    } else if (modZScore >= 3.5 && combinedErrors >= 3) {
      anomalyReason = `Robust spike: ${combinedErrors} failures vs median ${median.toFixed(1)}`;
    } else if (mean > 0 && combinedErrors >= Math.max(4, mean * 2.4)) {
      anomalyReason = `Volume surge: ${combinedErrors} failures (${(combinedErrors / mean).toFixed(1)}× baseline)`;
    } else if (
      bucket.criticalCount >= 2 &&
      median <= 1 &&
      combinedErrors > mean
    ) {
      anomalyReason = `Critical burst: ${bucket.criticalCount} critical/fatal events concentrated in window`;
    } else if (
      bucket.totalCount >= 5 &&
      combinedErrors >= 3 &&
      overallErrorRate > 0 &&
      errorRatePercent >= Math.max(50, overallErrorRate * 2.5)
    ) {
      anomalyReason = `Elevated error rate (${errorRatePercent}% vs ${overallErrorRate.toFixed(1)}% average)`;
    }

    const isAnomaly = Boolean(anomalyReason);

    // Find top error template inside this bucket's time window OR positional line range
    let topErrorTemplate: string | null = null;
    if (combinedErrors > 0) {
      const startMs = Date.parse(bucket.startTime);
      const endMs = Date.parse(bucket.endTime);
      const lineStartMatch = bucket.startTime.match(/^Line\s+(\d+)$/i);
      const lineEndMatch = bucket.endTime.match(/^Line\s+(\d+)$/i);
      const counts = new Map<string, number>();

      for (const e of entries) {
        if (e.level !== 'ERROR' && e.level !== 'CRITICAL' && e.level !== 'FATAL') continue;
        let inBucket = false;
        if (!Number.isNaN(startMs) && !Number.isNaN(endMs) && e.timestampMs !== null) {
          inBucket = e.timestampMs >= startMs && e.timestampMs <= endMs;
        } else if (lineStartMatch && lineEndMatch) {
          inBucket =
            e.lineNumber >= Number(lineStartMatch[1]) &&
            e.lineNumber <= Number(lineEndMatch[1]);
        }
        if (inBucket) {
          const tpl = e.normalizedMessage || e.message;
          counts.set(tpl, (counts.get(tpl) ?? 0) + 1);
        }
      }

      let bestCount = 0;
      for (const [tpl, cnt] of counts.entries()) {
        if (cnt > bestCount) {
          bestCount = cnt;
          topErrorTemplate = tpl;
        }
      }
    }

    return {
      bucketLabel: bucket.bucketLabel,
      startTime: bucket.startTime,
      endTime: bucket.endTime,
      totalCount: bucket.totalCount,
      errorCount: bucket.errorCount,
      criticalCount: bucket.criticalCount,
      baselineAvg: Number(mean.toFixed(1)),
      zScore,
      isAnomaly,
      topErrorTemplate,
      errorRatePercent,
      anomalyReason,
    };
  });
}

/**
 * Finds precursor warnings and errors occurring immediately before
 * CRITICAL / FATAL events (or the first major ERROR burst), correlating
 * shared trace IDs, services, and tight temporal proximity.
 */
export function buildCorrelationChains(entries: ParsedLogEntry[]): CorrelationChain[] {
  const chains: CorrelationChain[] = [];

  // Target CRITICAL / FATAL failures first; if none exist, anchor on top distinct ERROR spikes
  let anchors = entries
    .map((entry, idx) => ({ entry, idx }))
    .filter(({ entry }) => entry.level === 'CRITICAL' || entry.level === 'FATAL');

  if (anchors.length === 0) {
    const seenTemplates = new Set<string>();
    anchors = entries
      .map((entry, idx) => ({ entry, idx }))
      .filter(({ entry }) => {
        if (entry.level !== 'ERROR') return false;
        if (seenTemplates.has(entry.normalizedMessage)) return false;
        seenTemplates.add(entry.normalizedMessage);
        return true;
      });
  }

  for (const { entry: failure, idx } of anchors.slice(0, 6)) {
    const precedingEvents: PrecedingEvent[] = [];
    const relatedServices = new Set<string>([failure.service]);
    const windowStart = Math.max(0, idx - 20);

    for (let j = windowStart; j < idx; j++) {
      const prev = entries[j];
      const isSignificant =
        prev.level === 'WARNING' ||
        prev.level === 'ERROR' ||
        prev.level === 'CRITICAL' ||
        prev.level === 'FATAL';

      const sharesTrace = failure.traceId && prev.traceId && failure.traceId === prev.traceId;
      const sharesService = prev.service === failure.service;

      let deltaSeconds: number | null = null;
      if (failure.timestampMs !== null && prev.timestampMs !== null) {
        deltaSeconds = Number(((failure.timestampMs - prev.timestampMs) / 1000).toFixed(2));
        if (deltaSeconds > 180) continue; // Ignore unrelated events older than 3 minutes
      }

      if (isSignificant || sharesTrace) {
        relatedServices.add(prev.service);
        precedingEvents.push({
          lineNumber: prev.lineNumber,
          timestamp: prev.timestamp,
          level: prev.level,
          service: prev.service,
          message: prev.message.slice(0, 220),
          deltaSeconds,
        });
      } else if (sharesService && idx - j <= 3) {
        precedingEvents.push({
          lineNumber: prev.lineNumber,
          timestamp: prev.timestamp,
          level: prev.level,
          service: prev.service,
          message: prev.message.slice(0, 220),
          deltaSeconds,
        });
      }
    }

    const recentPreceding = precedingEvents.slice(-8);
    const hasPrecursors = recentPreceding.some(
      (p) => p.level === 'WARNING' || p.level === 'ERROR'
    );
    const confidenceScore = Math.min(
      95,
      45 +
        recentPreceding.length * 7 +
        (failure.traceId ? 15 : 0) +
        (hasPrecursors ? 12 : 0)
    );

    const summary =
      recentPreceding.length > 0
        ? `${recentPreceding.length} preceding signal(s) detected before ${failure.level} at line ${failure.lineNumber} (${failure.service}).`
        : `${failure.level} occurred at line ${failure.lineNumber} in ${failure.service} without preceding warnings in the immediate window.`;

    chains.push({
      id: `chain-${chains.length + 1}`,
      failureLine: failure.lineNumber,
      failureTimestamp: failure.timestamp,
      failureLevel: failure.level,
      failureService: failure.service,
      failureMessage: failure.message.slice(0, 260),
      precedingEvents: recentPreceding,
      relatedServices: Array.from(relatedServices),
      confidenceScore,
      summary,
    });
  }

  return chains;
}

/**
 * Builds an explainable Incident Causality Map connecting chronological phases
 * (precursor warnings, recurring errors, critical failures, and recoveries).
 * Distinguishes directly observed correlations (shared traceId or same-service
 * tight sequence) from inferred cross-service propagation dependencies.
 */
export function buildCausalityGraph(
  entries: ParsedLogEntry[],
  clusters: ErrorCluster[],
  chains: CorrelationChain[]
): CausalityGraph {
  const disclaimer =
    'Chronological correlation and inferred edges highlight plausible failure propagation and do not prove causation without code or infrastructure verification.';

  const significant = entries.filter(
    (e) =>
      e.level === 'WARNING' ||
      e.level === 'ERROR' ||
      e.level === 'CRITICAL' ||
      e.level === 'FATAL'
  );

  if (significant.length === 0) {
    const first = entries[0];
    return {
      nodes: first
        ? [
            {
              id: 'node-1',
              title: 'Healthy Log Stream',
              service: first.service,
              level: first.level,
              timestamp: first.timestamp,
              lineNumbers: [first.lineNumber],
              occurrenceCount: entries.length,
              kind: 'observed',
              evidenceExcerpt: first.message.slice(0, 180),
            },
          ]
        : [],
      edges: [],
      disclaimer,
    };
  }

  // Group consecutive/similar events into up to 7 chronological causality milestones
  const clusterLookup = new Map<string, ErrorCluster>();
  for (const c of clusters) {
    clusterLookup.set(c.template, c);
  }

  const nodes: CausalityNode[] = [];
  const seenKeys = new Set<string>();

  for (const entry of significant) {
    const groupKey = `${entry.level}:${entry.service}:${entry.normalizedMessage}`;
    const existingIdx = nodes.findIndex(
      (n) =>
        n.level === entry.level &&
        n.service === entry.service &&
        clusterLookup.get(entry.normalizedMessage)?.id ===
          clusterLookup.get(
            entries.find((e) => e.lineNumber === n.lineNumbers[0])?.normalizedMessage ?? ''
          )?.id
    );

    if (seenKeys.has(groupKey) && existingIdx >= 0) {
      const target = nodes[existingIdx];
      target.occurrenceCount += 1;
      if (target.lineNumbers.length < 8 && !target.lineNumbers.includes(entry.lineNumber)) {
        target.lineNumbers.push(entry.lineNumber);
      }
      continue;
    }

    if (nodes.length >= 7) {
      // Always keep the first CRITICAL/FATAL anchor if we haven't captured one yet
      const isSevere = entry.level === 'CRITICAL' || entry.level === 'FATAL';
      const hasSevere = nodes.some((n) => n.level === 'CRITICAL' || n.level === 'FATAL');
      if (!isSevere || hasSevere) continue;
      nodes.pop();
    }

    seenKeys.add(groupKey);
    const shortTitle = entry.message
      .replace(/\b(?:trace_id|request_id)=\S+/gi, '')
      .trim()
      .slice(0, 62);

    nodes.push({
      id: `node-${nodes.length + 1}`,
      title: shortTitle.length < entry.message.length ? `${shortTitle}...` : shortTitle,
      service: entry.service,
      level: entry.level,
      timestamp: entry.timestamp,
      lineNumbers: [entry.lineNumber],
      occurrenceCount: 1,
      kind: 'observed',
      evidenceExcerpt: entry.message.slice(0, 220),
    });
  }

  // Sort nodes chronologically by first observed line number
  nodes.sort((a, b) => (a.lineNumbers[0] ?? 0) - (b.lineNumbers[0] ?? 0));

  const edges: CausalityEdge[] = [];
  const entryByLine = new Map(entries.map((e) => [e.lineNumber, e]));

  for (let i = 0; i < nodes.length - 1; i++) {
    const src = nodes[i];
    const dst = nodes[i + 1];
    const srcEntry = entryByLine.get(src.lineNumbers[0]);
    const dstEntry = entryByLine.get(dst.lineNumbers[0]);

    let deltaSeconds: number | null = null;
    if (srcEntry?.timestampMs != null && dstEntry?.timestampMs != null) {
      deltaSeconds = Number(((dstEntry.timestampMs - srcEntry.timestampMs) / 1000).toFixed(2));
    }

    const sharesTrace = Boolean(
      srcEntry?.traceId && dstEntry?.traceId && srcEntry.traceId === dstEntry.traceId
    );
    const sameServiceTight =
      src.service === dst.service && (deltaSeconds === null || deltaSeconds <= 45);
    const linkedInChain = chains.some(
      (ch) =>
        ch.failureLine === dst.lineNumbers[0] &&
        ch.precedingEvents.some((p) => src.lineNumbers.includes(p.lineNumber))
    );

    const isObserved = sharesTrace || sameServiceTight || linkedInChain;
    edges.push({
      id: `edge-${i + 1}`,
      sourceId: src.id,
      targetId: dst.id,
      relationshipType: isObserved ? 'observed' : 'inferred',
      label: isObserved
        ? sharesTrace
          ? 'Shared trace'
          : deltaSeconds !== null
            ? `+${deltaSeconds}s observed`
            : 'Observed sequence'
        : deltaSeconds !== null
          ? `+${deltaSeconds}s inferred`
          : 'Inferred dependency',
      deltaSeconds,
      rationale: sharesTrace
        ? `Both events share trace_id=${srcEntry?.traceId} across ${src.service} and ${dst.service}.`
        : sameServiceTight
          ? `Occurred sequentially inside ${src.service}${deltaSeconds !== null ? ` within ${deltaSeconds}s` : ''}.`
          : `Chronologically preceded ${dst.service} failure${deltaSeconds !== null ? ` by ${deltaSeconds}s` : ''}; verify cross-service dependency.`,
    });
  }

  return {
    nodes,
    edges,
    disclaimer,
  };
}

