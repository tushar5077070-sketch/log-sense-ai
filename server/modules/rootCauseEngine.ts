import type {
  AnomalySpike,
  ChronologicalEventItem,
  CorrelationChain,
  DiagnosisStatus,
  ErrorCluster,
  LogSummaryStats,
  ParsedLogEntry,
  PotentialImpactSummary,
  RecommendationItem,
  RootCauseReport,
  SupportingEvidenceItem,
} from '../../src/types/logsense.ts';
import { redactText, sanitizeForPromptEvidence } from './secretRedactor.ts';

export interface EvidenceDossier {
  fileName: string;
  summaryText: string;
  topErrorClustersText: string;
  anomaliesText: string;
  correlationChainsText: string;
  traceCorrelationsText: string;
  representativeEntriesText: string;
  validLineNumbers: Set<number>;
}

/**
 * Groups entries sharing a traceId where at least one event is WARNING or higher.
 * Used for both prompt evidence enrichment and deterministic causal sequencing.
 */
function findTraceCorrelations(
  entries: ParsedLogEntry[],
  maxGroups = 4
): Array<{ traceId: string; events: ParsedLogEntry[] }> {
  const byTrace = new Map<string, ParsedLogEntry[]>();
  for (const e of entries) {
    if (!e.traceId) continue;
    const list = byTrace.get(e.traceId) ?? [];
    list.push(e);
    byTrace.set(e.traceId, list);
  }

  return Array.from(byTrace.entries())
    .map(([traceId, list]) => ({
      traceId,
      events: [...list].sort(
        (a, b) =>
          (a.timestampMs ?? Number.MAX_SAFE_INTEGER) -
            (b.timestampMs ?? Number.MAX_SAFE_INTEGER) ||
          a.lineNumber - b.lineNumber
      ),
    }))
    .filter(
      (g) =>
        g.events.length >= 2 &&
        g.events.some(
          (e) =>
            e.level === 'FATAL' ||
            e.level === 'CRITICAL' ||
            e.level === 'ERROR' ||
            e.level === 'WARNING'
        )
    )
    .sort((a, b) => {
      const aCrit = a.events.filter(
        (e) => e.level === 'FATAL' || e.level === 'CRITICAL' || e.level === 'ERROR'
      ).length;
      const bCrit = b.events.filter(
        (e) => e.level === 'FATAL' || e.level === 'CRITICAL' || e.level === 'ERROR'
      ).length;
      return bCrit - aCrit || b.events.length - a.events.length;
    })
    .slice(0, maxGroups);
}

function formatEntryForEvidence(e: ParsedLogEntry): string {
  const msg = sanitizeForPromptEvidence(redactText(e.message.slice(0, 280)));
  const extras: string[] = [];
  if (e.traceId) extras.push(`trace=${sanitizeForPromptEvidence(e.traceId)}`);
  if (e.errorCode) extras.push(`code=${sanitizeForPromptEvidence(e.errorCode)}`);
  if (e.sourceFormat) extras.push(`fmt=${e.sourceFormat}`);
  if (e.isMalformed) extras.push('MALFORMED');
  const metaSuffix = extras.length > 0 ? ` [${extras.join(' ')}]` : '';
  const stack = e.stackTrace
    ? `\n    Stack: ${sanitizeForPromptEvidence(
        redactText(e.stackTrace.split('\n').slice(0, 6).join(' | ').slice(0, 480))
      )}`
    : '';
  const safeService = sanitizeForPromptEvidence(redactText(e.service));
  return `L${e.lineNumber} | ${sanitizeForPromptEvidence(e.timestamp ?? 'NO_TS')} | ${sanitizeForPromptEvidence(e.level)} | ${safeService}${metaSuffix} | ${msg}${stack}`;
}

/**
 * Extracts a compact, bounded, secret-redacted evidence dossier from thousands
 * of parsed log lines so AI models never exceed token limits or receive secrets.
 */
export function buildEvidenceDossier(
  fileName: string,
  entries: ParsedLogEntry[],
  summary: LogSummaryStats,
  clusters: ErrorCluster[],
  anomalies: AnomalySpike[],
  chains: CorrelationChain[]
): EvidenceDossier {
  const validLineNumbers = new Set<number>();

  const summaryLines: string[] = [
    `File: ${sanitizeForPromptEvidence(redactText(fileName))}`,
    `Detected Format: ${summary.formatDetection?.label ?? 'Unknown'}${
      summary.formatDetection?.confidence !== undefined
        ? ` (confidence=${summary.formatDetection.confidence}%)`
        : ''
    }`,
    `Total Parsed Entries: ${summary.totalEntries} (Raw Lines: ${summary.totalRawLines})`,
    `Severity Counts: FATAL=${summary.severityCounts.FATAL}, CRITICAL=${summary.severityCounts.CRITICAL}, ERROR=${summary.severityCounts.ERROR}, WARNING=${summary.severityCounts.WARNING}, INFO=${summary.severityCounts.INFO}, DEBUG=${summary.severityCounts.DEBUG}, UNKNOWN=${summary.severityCounts.UNKNOWN}`,
    `Error Rate: ${summary.errorRatePercent}%`,
    `Time Window: ${summary.timeRange.start ?? 'N/A'} to ${summary.timeRange.end ?? 'N/A'} (Duration: ${summary.timeRange.durationLabel})`,
    `Services Observed: ${
      summary.services.length > 0
        ? summary.services
            .slice(0, 12)
            .map((s) => `${sanitizeForPromptEvidence(redactText(s.name))} (${s.count} logs, ${s.errorCount} errors)`)
            .join(', ')
        : 'None'
    }`,
    summary.firstFailure
      ? `First Failure: L${summary.firstFailure.lineNumber} [${summary.firstFailure.level}] (${summary.firstFailure.timestamp ?? 'no-ts'}) ${sanitizeForPromptEvidence(redactText(summary.firstFailure.message))}`
      : 'First Failure: None detected',
  ];

  if (summary.duplicateSummary) {
    summaryLines.push(
      `Deduplication: ${summary.duplicateSummary.exactDuplicateEvents} exact duplicate event(s) in ${summary.duplicateSummary.exactDuplicateGroupCount} group(s), ${summary.duplicateSummary.recurringPatternCount} recurring template(s)`
    );
  }
  if (summary.missingServiceCount) {
    summaryLines.push(`Data Quality: ${summary.missingServiceCount} entry(ies) missing service name`);
  }
  if (summary.missingTimestampCount) {
    summaryLines.push(`Data Quality: ${summary.missingTimestampCount} entry(ies) missing timestamp`);
  }
  if (summary.malformedLineCount > 0) {
    summaryLines.push(`Data Quality: ${summary.malformedLineCount} malformed/unstructured line(s) preserved`);
  }
  if (summary.isTruncated && summary.truncatedLineCount) {
    summaryLines.push(
      `Data Quality: INPUT TRUNCATED — ${summary.truncatedLineCount} trailing line(s) were not parsed`
    );
  }
  const uniqueErrorCodes = Array.from(
    new Set(entries.map((e) => e.errorCode).filter((c): c is string => Boolean(c)))
  ).slice(0, 12);
  if (uniqueErrorCodes.length > 0) {
    summaryLines.push(
      `Observed Error Codes: ${uniqueErrorCodes.map((c) => sanitizeForPromptEvidence(redactText(c))).join(', ')}`
    );
  }

  const summaryText = summaryLines.join('\n');

  const topErrorClustersText =
    clusters.length > 0
      ? clusters
          .slice(0, 12)
          .map((c, i) => {
            const dupeNote =
              c.isExactDuplicate && c.exactDuplicateCount
                ? `, exactDupes=${c.exactDuplicateCount}`
                : '';
            const stackNote = c.hasStackTrace ? ', hasStackTrace' : '';
            for (const ln of c.sampleLines.slice(0, 5)) validLineNumbers.add(ln);
            return `${i + 1}. [${c.level}] (${c.count}x, ${c.percentage}%, ${c.similarityGroup}${dupeNote}${stackNote}) Services=[${c.services.map((s) => sanitizeForPromptEvidence(redactText(s))).join(', ')}] Lines=[${c.sampleLines.slice(0, 5).map((l) => `L${l}`).join(', ')}] Sample="${sanitizeForPromptEvidence(redactText(c.sampleMessage.slice(0, 220)))}"`;
          })
          .join('\n')
      : 'No recurring ERROR or WARNING clusters detected.';

  const flaggedAnomalies = anomalies.filter((a) => a.isAnomaly);
  const anomaliesText =
    flaggedAnomalies.length > 0
      ? flaggedAnomalies
          .slice(0, 8)
          .map(
            (a) =>
              `- Bucket ${a.bucketLabel}: ${a.errorCount + a.criticalCount} errors/criticals vs baseline avg ${a.baselineAvg} (zScore=${a.zScore})${a.anomalyReason ? ` [${sanitizeForPromptEvidence(a.anomalyReason)}]` : ''}${a.topErrorTemplate ? `, top="${sanitizeForPromptEvidence(redactText(a.topErrorTemplate.slice(0, 140)))}"` : ''}`
          )
          .join('\n')
      : 'No abnormal statistical frequency spikes detected.';

  const correlationChainsText =
    chains.length > 0
      ? chains
          .slice(0, 4)
          .map((ch) => {
            validLineNumbers.add(ch.failureLine);
            const preLines = ch.precedingEvents
              .map((p) => {
                validLineNumbers.add(p.lineNumber);
                return `    - L${p.lineNumber} [${p.level}] (${sanitizeForPromptEvidence(redactText(p.service))}${p.deltaSeconds !== null ? `, -${p.deltaSeconds}s` : ''}): ${sanitizeForPromptEvidence(redactText(p.message.slice(0, 180)))}`;
              })
              .join('\n');
            return `Chain ${ch.id} (confidence=${ch.confidenceScore}%, services=[${ch.relatedServices.map((s) => sanitizeForPromptEvidence(redactText(s))).join(', ')}]):\n  Anchor L${ch.failureLine} [${ch.failureLevel}] (${sanitizeForPromptEvidence(redactText(ch.failureService))} @ ${ch.failureTimestamp ?? 'N/A'}): ${sanitizeForPromptEvidence(redactText(ch.failureMessage))}\n  Preceding Signals:\n${preLines || '    - None'}`;
          })
          .join('\n\n')
      : 'No multi-step correlation chains detected.';

  const traceGroups = findTraceCorrelations(entries, 4);
  const traceCorrelationsText =
    traceGroups.length > 0
      ? traceGroups
          .map((g) => {
            const lines = g.events.slice(0, 8).map((e) => {
              validLineNumbers.add(e.lineNumber);
              return `    - ${formatEntryForEvidence(e)}`;
            });
            return `Trace ${sanitizeForPromptEvidence(redactText(g.traceId))} (${g.events.length} events):\n${lines.join('\n')}`;
          })
          .join('\n\n')
      : 'No trace-ID correlated failure sequences found.';

  // Collect high-signal lines + ±2 context lines around key anchors, capped at 60 entries
  const selectedEntries: ParsedLogEntry[] = [];
  const seenLines = new Set<number>();

  const addEntry = (e: ParsedLogEntry) => {
    if (seenLines.has(e.lineNumber) || selectedEntries.length >= 60) return;
    seenLines.add(e.lineNumber);
    validLineNumbers.add(e.lineNumber);
    selectedEntries.push(e);
  };

  const addContextAroundLine = (targetLine: number, radius = 2) => {
    const idx = entries.findIndex((e) => e.lineNumber === targetLine);
    if (idx === -1) return;
    for (let i = Math.max(0, idx - radius); i <= Math.min(entries.length - 1, idx + radius); i++) {
      addEntry(entries[i]);
    }
  };

  // Prioritize context around first failure & top chain anchors first
  if (summary.firstFailure) {
    addContextAroundLine(summary.firstFailure.lineNumber, 2);
  }
  for (const ch of chains.slice(0, 2)) {
    addContextAroundLine(ch.failureLine, 2);
  }

  // Then add high-signal severity entries
  for (const e of entries) {
    if (e.level === 'FATAL' || e.level === 'CRITICAL') addEntry(e);
  }
  for (const e of entries) {
    if (e.level === 'ERROR') addEntry(e);
  }
  for (const e of entries) {
    if (e.level === 'WARNING') addEntry(e);
  }
  if (selectedEntries.length < 15) {
    for (const e of entries.slice(0, 15)) addEntry(e);
  }

  selectedEntries.sort((a, b) => a.lineNumber - b.lineNumber);

  const representativeEntriesText = selectedEntries
    .map(formatEntryForEvidence)
    .join('\n');

  return {
    fileName,
    summaryText,
    topErrorClustersText,
    anomaliesText,
    correlationChainsText,
    traceCorrelationsText,
    representativeEntriesText,
    validLineNumbers,
  };
}

function cleanStringArray(arr: unknown, maxItems = 12): string[] {
  if (!Array.isArray(arr)) return [];
  return arr
    .map((item) => (typeof item === 'string' ? item.trim() : ''))
    .filter(Boolean)
    .slice(0, maxItems);
}

function normalizeDiagnosisStatus(val: unknown): DiagnosisStatus {
  if (val === 'confirmed' || val === 'probable' || val === 'inconclusive') {
    return val;
  }
  return 'probable';
}

function normalizeImpactSeverity(
  val: unknown
): PotentialImpactSummary['severity'] {
  if (
    val === 'Critical' ||
    val === 'High' ||
    val === 'Medium' ||
    val === 'Low' ||
    val === 'Unknown'
  ) {
    return val;
  }
  return 'Unknown';
}

/**
 * Verifies every cited line number in supportingEvidence and chronologicalSequence
 * against the actual parsed log entries, overwriting timestamp/level/service/excerpt
 * verbatim from the redacted source log line so hallucinated evidence cannot pass through.
 * Also applies conservative uncertainty & diagnosisStatus caps when evidence is sparse.
 */
export function verifyAndGroundReport(
  raw: Partial<Omit<RootCauseReport, 'mode' | 'modelName' | 'generatedAt'>>,
  entries: ParsedLogEntry[],
  summary: LogSummaryStats,
  meta: { mode: 'gemini' | 'local-heuristic'; modelName: string; notice?: string }
): RootCauseReport {
  const entryByLine = new Map<number, ParsedLogEntry>();
  for (const e of entries) {
    entryByLine.set(e.lineNumber, e);
  }

  // Ground supportingEvidence strictly to real log lines
  const seenEvidenceLines = new Set<number>();
  const verifiedEvidence: SupportingEvidenceItem[] = [];
  for (const ev of raw.supportingEvidence ?? []) {
    const ln = Number(ev?.lineNumber);
    if (!Number.isInteger(ln) || !entryByLine.has(ln) || seenEvidenceLines.has(ln)) {
      continue;
    }
    const source = entryByLine.get(ln)!;
    seenEvidenceLines.add(ln);
    verifiedEvidence.push({
      lineNumber: source.lineNumber,
      timestamp: source.timestamp ?? 'No timestamp',
      level: source.level,
      service: source.service,
      sourceFormat: source.sourceFormat,
      excerpt: redactText(source.message.slice(0, 260)),
      relevance:
        typeof ev.relevance === 'string' && ev.relevance.trim()
          ? ev.relevance.trim()
          : `${source.level} event recorded by ${source.service}`,
    });
  }

  // Ground chronologicalSequence strictly to real log lines and sort chronologically
  const seenSeqLines = new Set<number>();
  const verifiedSequenceRaw: Array<{ item: ChronologicalEventItem; sortKey: number }> = [];
  for (const ev of raw.chronologicalSequence ?? []) {
    const ln = Number(ev?.lineNumber);
    if (!Number.isInteger(ln) || !entryByLine.has(ln) || seenSeqLines.has(ln)) {
      continue;
    }
    const source = entryByLine.get(ln)!;
    seenSeqLines.add(ln);
    verifiedSequenceRaw.push({
      sortKey: source.timestampMs ?? Number.MAX_SAFE_INTEGER,
      item: {
        lineNumber: source.lineNumber,
        timestamp: source.timestamp ?? 'No timestamp',
        level: source.level,
        service: source.service,
        event:
          typeof ev.event === 'string' && ev.event.trim()
            ? ev.event.trim()
            : redactText(source.message.slice(0, 200)),
        causalLink:
          typeof ev.causalLink === 'string' && ev.causalLink.trim()
            ? ev.causalLink.trim()
            : 'Observed in sequence; causality requires verification.',
        relationshipType: ev.relationshipType === 'observed' ? 'observed' : 'hypothesis',
      },
    });
  }
  verifiedSequenceRaw.sort(
    (a, b) => a.sortKey - b.sortKey || a.item.lineNumber - b.item.lineNumber
  );
  const chronologicalSequence = verifiedSequenceRaw.map((r) => r.item);

  // Conservative confidence & diagnosisStatus verification
  const problemCount =
    summary.severityCounts.FATAL +
    summary.severityCounts.CRITICAL +
    summary.severityCounts.ERROR;
  const totalEntries = Math.max(1, summary.totalEntries);
  const missingTsRatio = (summary.missingTimestampCount ?? 0) / totalEntries;
  const missingSvcRatio = (summary.missingServiceCount ?? 0) / totalEntries;
  const hasStackTrace = entries.some((e) => Boolean(e.stackTrace));

  let diagnosisStatus = normalizeDiagnosisStatus(raw.diagnosisStatus);
  let score = Math.max(5, Math.min(95, Math.round(Number(raw.confidence?.score ?? 55))));
  const caveats: string[] = [];

  if (problemCount > 0 && verifiedEvidence.length === 0) {
    diagnosisStatus = 'inconclusive';
    score = Math.min(score, 45);
    caveats.push('No cited log lines could be verified against the uploaded source file.');
  }
  if (diagnosisStatus === 'confirmed') {
    if (
      verifiedEvidence.length < 2 ||
      summary.isTruncated ||
      problemCount === 0 ||
      (!hasStackTrace && verifiedSequenceRaw.length < 2)
    ) {
      diagnosisStatus = 'probable';
      caveats.push(
        'Downgraded from confirmed to probable because logs alone do not provide complete proof across runtime state and dependencies.'
      );
    }
  }
  if (missingTsRatio > 0.5) {
    score = Math.min(score, 65);
    caveats.push(
      `Over half of entries (${summary.missingTimestampCount}/${summary.totalEntries}) lack timestamps, so event ordering may be unreliable.`
    );
  }
  if (missingSvcRatio > 0.5) {
    score = Math.min(score, 70);
    caveats.push(
      `Over half of entries (${summary.missingServiceCount}/${summary.totalEntries}) lack explicit service names.`
    );
  }
  if (summary.isTruncated && summary.truncatedLineCount) {
    score = Math.min(score, 75);
    caveats.push(
      `Input was truncated (${summary.truncatedLineCount.toLocaleString()} trailing lines omitted); earlier or later causes may be missing.`
    );
  }
  if (problemCount === 0 && summary.severityCounts.WARNING === 0 && (summary.malformedLineCount > 0 || summary.isTruncated)) {
    diagnosisStatus = 'inconclusive';
    score = Math.min(score, 50);
  }

  const confidenceLevel: 'High' | 'Medium' | 'Low' =
    score >= 75 ? 'High' : score >= 45 ? 'Medium' : 'Low';

  const uncertaintyParts = [
    typeof raw.uncertaintyNote === 'string' ? raw.uncertaintyNote.trim() : '',
    ...caveats,
  ].filter(Boolean);

  const rawImpact = raw.potentialImpact;
  const potentialImpact: PotentialImpactSummary | undefined = rawImpact
    ? {
        severity: normalizeImpactSeverity(rawImpact.severity),
        summary: rawImpact.summary?.trim() || 'Impact could not be fully determined from logs alone.',
        affectedServices: cleanStringArray(rawImpact.affectedServices, 12),
        userFacingEffects: cleanStringArray(rawImpact.userFacingEffects, 8),
        observedVsInferred:
          rawImpact.observedVsInferred?.trim() ||
          'Impact estimates are inferred from logged error rates and severity; confirm with user-facing SLI/error metrics.',
      }
    : undefined;

  const debuggingSteps = cleanStringArray(raw.debuggingSteps, 10);
  const missingInformation = cleanStringArray(raw.missingInformation, 10);

  return {
    mode: meta.mode,
    modelName: meta.modelName,
    generatedAt: new Date().toISOString(),
    ...(meta.notice ? { notice: meta.notice } : {}),
    diagnosisStatus,
    ...(uncertaintyParts.length > 0 ? { uncertaintyNote: uncertaintyParts.join(' ') } : {}),
    executiveSummary: raw.executiveSummary?.trim() || 'No executive summary generated.',
    relatedErrors: cleanStringArray(raw.relatedErrors, 10),
    triggerEvent: raw.triggerEvent?.trim() || 'No clear trigger event identified in the uploaded logs.',
    probableRootCause:
      raw.probableRootCause?.trim() ||
      'Unable to determine a probable root cause from the available log evidence.',
    confirmedObservations: cleanStringArray(raw.confirmedObservations, 12),
    hypotheses: cleanStringArray(raw.hypotheses, 10),
    supportingEvidence: verifiedEvidence,
    chronologicalSequence,
    ...(potentialImpact ? { potentialImpact } : {}),
    debuggingSteps:
      debuggingSteps.length > 0
        ? debuggingSteps
        : cleanStringArray(
            (raw.recommendations ?? []).flatMap((r) => r.debuggingSteps ?? []),
            8
          ),
    alternativeCauses: cleanStringArray(raw.alternativeCauses, 8),
    missingInformation,
    confidence: {
      level: confidenceLevel,
      score,
      rationale:
        raw.confidence?.rationale?.trim() ||
        'Confidence score adjusted based on verified evidence density and log metadata completeness.',
    },
    recommendations: Array.isArray(raw.recommendations) ? raw.recommendations : [],
  };
}

interface HeuristicRule {
  id: string;
  title: string;
  regex: RegExp;
  rootCause: string;
  explanation: string;
  userImpact: string;
  debuggingSteps: string[];
  possibleSolutions: string[];
  preventionSteps: string[];
}

const LOCAL_RULES: HeuristicRule[] = [
  {
    id: 'db-connection',
    title: 'Database Connection & Pool Exhaustion',
    regex: /database|postgres|mysql|mongo|sql|econnrefused.*5432|connection pool|too many connections|deadlock|connection refused.*db|acquire.*connection/i,
    rootCause: 'Database connectivity failure or connection pool exhaustion prevented services from completing queries.',
    explanation: 'Logs show repeated database connection errors, pool acquisition timeouts, or refused connections preceding service-level failures.',
    userImpact: 'Requests requiring reads or writes against the affected database likely failed with 5xx errors or elevated latency.',
    debuggingSteps: [
      'Inspect active database connection count and max_connections setting on the DB server.',
      'Check network security groups, firewall rules, and database host reachability from the application tier.',
      'Review slow query logs and unclosed transactions around the first recorded warning timestamp.',
    ],
    possibleSolutions: [
      'Verify database connection pool limits and ensure connections are released in finally/cleanup blocks.',
      'Configure connection retry with exponential backoff and circuit breaking on startup/queries.',
      'Tune statement timeout and idle connection eviction parameters.',
    ],
    preventionSteps: [
      'Add connection pool saturation alerts (e.g., alert when active connections exceed 80% capacity).',
      'Use automated readiness probes that test database connectivity before routing traffic.',
    ],
  },
  {
    id: 'memory-oom',
    title: 'Memory Overload / Out-of-Memory (OOM)',
    regex: /out of memory|oom|heap|allocation failed|memory limit|gc overhead|killed process|enomem|java\.lang\.outofmemoryerror/i,
    rootCause: 'Application heap or container memory limit was exhausted, triggering allocation failures or process termination.',
    explanation: 'Warning signs of rising memory pressure or garbage collection stalls escalated into OOM errors or process crashes.',
    userImpact: 'In-flight requests on crashing workers were likely dropped, causing intermittent 502/503 responses and degraded throughput.',
    debuggingSteps: [
      'Capture a heap snapshot or memory profile under comparable request concurrency.',
      'Inspect large in-memory caches, unbounded queues, or unpaginated query payloads.',
      'Check container memory limits (cgroup / Kubernetes limits) versus runtime heap flags.',
    ],
    possibleSolutions: [
      'Stream large datasets and enforce pagination limits instead of buffering full payloads in memory.',
      'Set bounded eviction policies (max items / TTL) on in-memory caches.',
      'Adjust container memory allocation and runtime max-heap flags proportionately.',
    ],
    preventionSteps: [
      'Configure memory utilization alerts at 75% and 90% of container limits.',
      'Include soak/load tests in CI to detect monotonic heap growth before release.',
    ],
  },
  {
    id: 'auth-failure',
    title: 'Authentication / Token Validation Failure',
    regex: /unauthorized|401|403|invalid token|jwt|expired|authentication failed|signature|oauth|permission denied|invalid credentials/i,
    rootCause: 'Authentication tokens, signing keys, or identity provider validation checks failed across incoming requests.',
    explanation: 'Repeated 401/403 or token verification errors indicate expired credentials, clock skew, or key rotation mismatch.',
    userImpact: 'Affected users or service-to-service callers were likely blocked from accessing protected endpoints.',
    debuggingSteps: [
      'Verify signing key / JWKS endpoint availability and check whether keys were recently rotated.',
      'Check system clock synchronization (NTP) across auth and API nodes for JWT exp/nbf drift.',
      'Inspect identity provider error codes and client credential scopes.',
    ],
    possibleSolutions: [
      'Refresh cached public signing keys (JWKS) dynamically on unknown key ID (kid) errors.',
      'Ensure token refresh flows handle expiration gracefully before firing downstream calls.',
      'Validate environment secrets and service-to-service IAM role bindings.',
    ],
    preventionSteps: [
      'Implement dual-key overlap windows during JWT signing key rotation.',
      'Monitor spikes in 401/403 rates by endpoint and client version.',
    ],
  },
  {
    id: 'api-timeout',
    title: 'Upstream API Timeout & Latency Cascade',
    regex: /timeout|timed out|etimedout|504|gateway timeout|deadline exceeded|read timeout|upstream/i,
    rootCause: 'Slow or unresponsive upstream service calls exceeded request timeouts, causing cascading failures.',
    explanation: 'Repeated timeout errors exhausted worker threads or upstream gateways and degraded dependent requests.',
    userImpact: 'Dependent endpoints likely experienced slow responses and gateway timeout (504) errors.',
    debuggingSteps: [
      'Trace upstream endpoint latency percentiles (p95/p99) during the incident window.',
      'Identify whether timeouts cluster on a specific downstream host or external vendor API.',
      'Check whether retry storms multiplied load on an already degraded dependency.',
    ],
    possibleSolutions: [
      'Enforce strict per-hop HTTP client timeouts with jittered backoff and bounded retries.',
      'Add circuit breakers to fail fast when an upstream dependency error rate crosses a threshold.',
      'Offload non-critical external calls to asynchronous background queues.',
    ],
    preventionSteps: [
      'Set SLA latency budgets and alert on p95 latency regression before hard timeouts trigger.',
      'Bulkhead thread/connection pools per downstream dependency so one slow vendor cannot starve all routes.',
    ],
  },
  {
    id: 'network-connectivity',
    title: 'Network / DNS Connectivity Disruption',
    regex: /econnreset|enotfound|dns|network unreachable|ehostunreach|socket hang up|tls|ssl handshake|broken pipe/i,
    rootCause: 'Transient or persistent network, DNS resolution, or TLS handshake failures disrupted inter-service communication.',
    explanation: 'Low-level socket resets, DNS lookup failures, or TLS errors prevented stable transport between services.',
    userImpact: 'Inter-service calls and external requests across affected routes likely failed intermittently or timed out.',
    debuggingSteps: [
      'Test DNS resolution and TCP connectivity between the affected source and target hosts.',
      'Inspect TLS certificate expiration dates and intermediate CA trust chains.',
      'Check load balancer idle timeout settings relative to application keep-alive timeouts.',
    ],
    possibleSolutions: [
      'Align application HTTP keep-alive timeouts slightly below load balancer idle timeouts to avoid stale sockets.',
      'Enable local DNS caching and verify certificate renewal automation.',
      'Add idempotent retry logic for transient ECONNRESET / socket hang up faults.',
    ],
    preventionSteps: [
      'Add synthetic TLS certificate expiry and DNS health checks.',
      'Monitor socket reset and DNS latency metrics across cluster nodes.',
    ],
  },
  {
    id: 'server-crash',
    title: 'Unhandled Exception & Server Process Crash',
    regex: /crash|uncaught|unhandled|segfault|panic|sigterm|sigkill|exit code|fatal|service unavailable|503/i,
    rootCause: 'An unhandled runtime exception or fatal process signal terminated the application worker.',
    explanation: 'Critical/Fatal log records indicate process termination or unhandled runtime exceptions impacting service availability.',
    userImpact: 'Workers handling active requests terminated abruptly, likely producing 503/connection-reset errors until restarted.',
    debuggingSteps: [
      'Inspect the exact stack trace and input payload immediately preceding the fatal exit.',
      'Check orchestrator events (Kubernetes pod restarts, exit codes 137/143/1) at the failure timestamp.',
      'Review recent deployments or configuration changes prior to the first crash.',
    ],
    possibleSolutions: [
      'Add defensive null/schema validation and top-level error boundaries around failing handlers.',
      'Implement graceful shutdown handlers for SIGTERM to drain active requests safely.',
    ],
    preventionSteps: [
      'Enforce strict input schema validation and unit tests for edge-case payloads.',
      'Enable automated crash-loop alerting and canary rollout verification.',
    ],
  },
];

function collectMissingInformation(
  entries: ParsedLogEntry[],
  summary: LogSummaryStats,
  chains: CorrelationChain[],
  traceGroups: Array<{ traceId: string; events: ParsedLogEntry[] }>
): string[] {
  const gaps: string[] = [];
  if (summary.missingTimestampCount && summary.missingTimestampCount > 0) {
    gaps.push(
      `Timestamps are missing on ${summary.missingTimestampCount} of ${summary.totalEntries} entries, limiting exact chronological sequencing.`
    );
  }
  if (summary.missingServiceCount && summary.missingServiceCount > 0) {
    gaps.push(
      `Service names are missing on ${summary.missingServiceCount} of ${summary.totalEntries} entries, obscuring which component emitted those events.`
    );
  }
  if (!entries.some((e) => Boolean(e.stackTrace))) {
    gaps.push('No stack traces were recorded in the logs to pinpoint exact source files or functions.');
  }
  if (traceGroups.length === 0) {
    gaps.push(
      'No cross-event trace IDs linked warnings to downstream failures, so propagation links remain inferred rather than proven.'
    );
  }
  if (summary.malformedLineCount > 0) {
    gaps.push(
      `${summary.malformedLineCount} malformed/unstructured line(s) could not be fully parsed; verify raw content for omitted context.`
    );
  }
  if (summary.isTruncated && summary.truncatedLineCount) {
    gaps.push(
      `${summary.truncatedLineCount.toLocaleString()} trailing line(s) were truncated due to the input cap; recovery or escalation events may be missing.`
    );
  }
  if (chains.length === 0) {
    gaps.push('Logs do not include clear preceding warning signals before the recorded failures.');
  }
  // Always note non-log telemetry needed to confirm a root cause
  gaps.push(
    'Deployment history / config changes immediately preceding the incident start window are not present in application logs.'
  );
  gaps.push(
    'Infrastructure and dependency metrics (CPU, memory, DB connections, upstream p95 latency) are needed to confirm resource saturation vs. external failure.'
  );
  return gaps;
}

/**
 * Deterministic local rule-based root cause analysis engine.
 * Explicitly labeled as 'local-heuristic' when Gemini API key is unavailable or bypassed.
 */
export function runLocalRuleBasedAnalysis(
  entries: ParsedLogEntry[],
  summary: LogSummaryStats,
  clusters: ErrorCluster[],
  anomalies: AnomalySpike[],
  chains: CorrelationChain[],
  notice?: string
): RootCauseReport {
  const problemEntries = entries.filter(
    (e) =>
      e.level === 'FATAL' ||
      e.level === 'CRITICAL' ||
      e.level === 'ERROR' ||
      e.level === 'WARNING'
  );

  const matchedRules = LOCAL_RULES.map((rule) => {
    const matches = problemEntries.filter((e) =>
      rule.regex.test(`${e.message} ${e.stackTrace ?? ''}`)
    );
    return { rule, matchCount: matches.length, matches };
  })
    .filter((m) => m.matchCount > 0)
    .sort((a, b) => b.matchCount - a.matchCount);

  const primaryMatch = matchedRules[0];
  const primary = primaryMatch?.rule;
  const secondary = matchedRules.slice(1, 3).map((m) => m.rule);

  const totalProblemCount =
    summary.severityCounts.FATAL +
    summary.severityCounts.CRITICAL +
    summary.severityCounts.ERROR;

  const topCluster = clusters[0];
  const spikeBuckets = anomalies.filter((a) => a.isAnomaly);
  const traceGroups = findTraceCorrelations(entries, 3);
  const affectedServices = summary.services
    .filter((s) => s.errorCount > 0)
    .map((s) => s.name);
  const errorCodes = Array.from(
    new Set(entries.map((e) => e.errorCode).filter((c): c is string => Boolean(c)))
  ).slice(0, 6);

  // Curate grounded supportingEvidence: first failure, criticals, chain anchor + trigger, top cluster line
  const evidenceMap = new Map<number, SupportingEvidenceItem>();
  const addEvidence = (e: ParsedLogEntry | undefined, relevance: string) => {
    if (!e || evidenceMap.has(e.lineNumber) || evidenceMap.size >= 8) return;
    evidenceMap.set(e.lineNumber, {
      lineNumber: e.lineNumber,
      timestamp: e.timestamp ?? 'No timestamp',
      level: e.level,
      service: e.service,
      sourceFormat: e.sourceFormat,
      excerpt: redactText(e.message.slice(0, 260)),
      relevance,
    });
  };

  if (summary.firstFailure) {
    addEvidence(
      entries.find((e) => e.lineNumber === summary.firstFailure!.lineNumber),
      'Earliest recorded failure in chronological order'
    );
  }
  if (chains[0]) {
    if (chains[0].precedingEvents[0]) {
      addEvidence(
        entries.find((e) => e.lineNumber === chains[0].precedingEvents[0].lineNumber),
        `Preceding signal observed before anchor failure at L${chains[0].failureLine}`
      );
    }
    addEvidence(
      entries.find((e) => e.lineNumber === chains[0].failureLine),
      'Primary correlation chain failure anchor'
    );
  }
  for (const e of problemEntries) {
    if (e.level === 'FATAL' || e.level === 'CRITICAL') {
      addEvidence(e, 'Critical/Fatal failure event');
    }
  }
  if (topCluster?.sampleLines[0]) {
    addEvidence(
      entries.find((e) => e.lineNumber === topCluster.sampleLines[0]),
      `Representative line from top recurring cluster (${topCluster.count}x)`
    );
  }
  for (const e of problemEntries) {
    addEvidence(e, 'Error or warning signal matching investigation pattern');
  }
  const supportingEvidence = Array.from(evidenceMap.values());

  // Build chronological sequence with explicit causal links (observed vs hypothesis)
  const seqCandidates = new Map<number, { entry: ParsedLogEntry; causalLink: string; relationshipType: 'observed' | 'hypothesis' }>();

  if (traceGroups[0]) {
    const tEvents = traceGroups[0].events.slice(0, 6);
    tEvents.forEach((ev, idx) => {
      const prev = idx > 0 ? tEvents[idx - 1] : null;
      seqCandidates.set(ev.lineNumber, {
        entry: ev,
        relationshipType: 'observed',
        causalLink: prev
          ? `Shared traceId "${traceGroups[0].traceId}" links this event after L${prev.lineNumber} (${prev.service}).`
          : `First observed event in traceId "${traceGroups[0].traceId}".`,
      });
    });
  } else if (chains[0]) {
    const chain = chains[0];
    chain.precedingEvents.forEach((pre, idx) => {
      const entry = entries.find((e) => e.lineNumber === pre.lineNumber);
      if (!entry) return;
      seqCandidates.set(entry.lineNumber, {
        entry,
        relationshipType: 'hypothesis',
        causalLink:
          idx === 0
            ? `Earliest warning/error signal recorded ${pre.deltaSeconds !== null ? `${pre.deltaSeconds}s ` : ''}prior to anchor failure L${chain.failureLine}.`
            : `Occurred ${pre.deltaSeconds !== null ? `${pre.deltaSeconds}s ` : ''}before L${chain.failureLine}; temporal proximity suggests possible escalation.`,
      });
    });
    const anchor = entries.find((e) => e.lineNumber === chain.failureLine);
    if (anchor) {
      seqCandidates.set(anchor.lineNumber, {
        entry: anchor,
        relationshipType: 'hypothesis',
        causalLink: `Failure anchor following ${chain.precedingEvents.length} preceding signal(s); may be a downstream consequence.`,
      });
    }
  } else {
    problemEntries.slice(0, 6).forEach((ev, idx) => {
      seqCandidates.set(ev.lineNumber, {
        entry: ev,
        relationshipType: 'observed',
        causalLink:
          idx === 0
            ? 'Earliest recorded warning/error entry in the analyzed log window.'
            : 'Recorded later in the same log window; no shared traceId confirms direct causation.',
      });
    });
  }

  const chronologicalSequence: ChronologicalEventItem[] = Array.from(seqCandidates.values())
    .sort(
      (a, b) =>
        (a.entry.timestampMs ?? Number.MAX_SAFE_INTEGER) -
          (b.entry.timestampMs ?? Number.MAX_SAFE_INTEGER) ||
        a.entry.lineNumber - b.entry.lineNumber
    )
    .map(({ entry, causalLink, relationshipType }) => ({
      lineNumber: entry.lineNumber,
      timestamp: entry.timestamp ?? 'No timestamp',
      level: entry.level,
      service: entry.service,
      event: redactText(entry.message.slice(0, 200)),
      causalLink,
      relationshipType,
    }));

  // Confirmed observations strictly referencing actual log metrics & lines
  const confirmedObservations: string[] = [
    `Parsed ${summary.totalEntries} log entries (${summary.formatDetection?.label ?? 'unknown format'}) across ${summary.services.length} service label(s): ${totalProblemCount} error/critical/fatal, ${summary.severityCounts.WARNING} warning(s).`,
  ];
  if (summary.firstFailure) {
    confirmedObservations.push(
      `First recorded failure occurred at L${summary.firstFailure.lineNumber} [${summary.firstFailure.level}] (${summary.firstFailure.timestamp ?? 'no timestamp'}): "${redactText(summary.firstFailure.message.slice(0, 140))}".`
    );
  }
  if (topCluster) {
    confirmedObservations.push(
      `Most frequent pattern occurred ${topCluster.count} time(s) (${topCluster.percentage}% of problem events, sample L${topCluster.sampleLines[0]}): "${redactText(topCluster.sampleMessage.slice(0, 140))}".`
    );
  }
  if (errorCodes.length > 0) {
    confirmedObservations.push(`Observed explicit error code(s): ${errorCodes.join(', ')}.`);
  }
  if (traceGroups.length > 0) {
    confirmedObservations.push(
      `Found ${traceGroups.length} trace ID(s) linking multiple events, including "${traceGroups[0].traceId}" across ${new Set(traceGroups[0].events.map((e) => e.service)).size} service(s).`
    );
  }
  if (spikeBuckets.length > 0) {
    confirmedObservations.push(
      `Detected ${spikeBuckets.length} abnormal error-rate spike(s), peaking at ${spikeBuckets[0].bucketLabel} (z-score ${spikeBuckets[0].zScore}).`
    );
  }

  // Hypotheses clearly separated from facts
  const hypotheses: string[] = [];
  if (primary) {
    hypotheses.push(
      `Pattern matching suggests "${primary.title}" is a probable contributor based on ${primaryMatch.matchCount} matching entries (first at L${primaryMatch.matches[0].lineNumber}).`
    );
  } else if (totalProblemCount === 0) {
    hypotheses.push('No fatal or error conditions were detected in the analyzed log entries.');
  } else {
    hypotheses.push(
      'Errors do not match a single built-in signature; an application-specific logic or configuration defect may be responsible.'
    );
  }
  if (chains.length > 0 && chains[0].precedingEvents.length > 0) {
    const firstPre = chains[0].precedingEvents[0];
    hypotheses.push(
      `Preceding [${firstPre.level}] event at L${firstPre.lineNumber} (${firstPre.service}) may have triggered or contributed to the failure at L${chains[0].failureLine}; verify whether they share a dependency.`
    );
  }

  // Build log-specific top-level debugging steps referencing real services/lines/error codes
  const specificDebuggingSteps: string[] = [];
  if (summary.firstFailure) {
    specificDebuggingSteps.push(
      `Inspect L${summary.firstFailure.lineNumber} (${summary.firstFailure.timestamp ?? 'no timestamp'}) and ±5 surrounding lines to confirm the exact failure trigger.`
    );
  }
  if (affectedServices.length > 0) {
    specificDebuggingSteps.push(
      `Check runtime health, recent deploys, and upstream dependencies for affected service(s): ${affectedServices.slice(0, 4).join(', ')}.`
    );
  }
  if (errorCodes.length > 0) {
    specificDebuggingSteps.push(
      `Look up error code(s) ${errorCodes.join(', ')} in application source code and dependency error docs.`
    );
  }
  if (traceGroups[0]) {
    specificDebuggingSteps.push(
      `Query distributed tracing or full service logs for traceId "${traceGroups[0].traceId}" to follow the complete request lifecycle.`
    );
  }
  if (primary) {
    specificDebuggingSteps.push(...primary.debuggingSteps);
  }

  // Impact assessment clearly separating observed counts from inferred effects
  const impactSeverity: PotentialImpactSummary['severity'] =
    summary.severityCounts.FATAL > 0 || summary.severityCounts.CRITICAL >= 2
      ? 'Critical'
      : summary.severityCounts.CRITICAL > 0 || summary.errorRatePercent >= 25
        ? 'High'
        : totalProblemCount > 0
          ? 'Medium'
          : summary.severityCounts.WARNING > 0
            ? 'Low'
            : 'Unknown';

  const potentialImpact: PotentialImpactSummary = {
    severity: impactSeverity,
    summary:
      totalProblemCount === 0
        ? `No error/critical events observed (${summary.severityCounts.WARNING} warnings across ${summary.totalEntries} entries).`
        : `${totalProblemCount} failure event(s) (${summary.errorRatePercent}% error rate) recorded across ${affectedServices.length || 1} service(s)${affectedServices.length > 0 ? ` (${affectedServices.slice(0, 4).join(', ')})` : ''}.`,
    affectedServices: affectedServices.slice(0, 8),
    userFacingEffects:
      totalProblemCount === 0
        ? ['No direct user-facing failure inferred from these logs.']
        : [
            primary?.userImpact ??
              'Requests hitting the failing code paths likely experienced errors or degraded latency.',
            ...(spikeBuckets.length > 0
              ? [`Error bursts peaking at ${spikeBuckets[0].bucketLabel} suggest concentrated outage/degradation windows.`]
              : []),
          ],
    observedVsInferred: `Observed: ${totalProblemCount} error/critical/fatal lines (${summary.errorRatePercent}% error rate). Inferred: actual user-facing failure percentage and latency impact cannot be confirmed from logs alone without request-level SLO metrics.`,
  };

  const recommendations: RecommendationItem[] = primary
    ? [
        {
          title: primary.title,
          explanation: `${primary.explanation}${affectedServices.length > 0 ? ` Affected service(s): ${affectedServices.slice(0, 4).join(', ')}.` : ''}${primaryMatch.matches[0] ? ` First observed at L${primaryMatch.matches[0].lineNumber}.` : ''}`,
          debuggingSteps: specificDebuggingSteps.slice(0, 6),
          possibleSolutions: primary.possibleSolutions,
          preventionSteps: primary.preventionSteps,
        },
        ...secondary.map((s) => ({
          title: s.title,
          explanation: s.explanation,
          debuggingSteps: s.debuggingSteps,
          possibleSolutions: s.possibleSolutions,
          preventionSteps: s.preventionSteps,
        })),
      ]
    : [
        {
          title: 'Targeted Log Inspection',
          explanation:
            totalProblemCount > 0
              ? 'Local rule engine detected errors that do not match built-in signatures; inspect highlighted lines directly.'
              : 'No critical error bursts were observed in the uploaded log window.',
          debuggingSteps:
            specificDebuggingSteps.length > 0
              ? specificDebuggingSteps.slice(0, 5)
              : [
                  'Review the earliest warning or error line in Log Explorer with surrounding context.',
                  'Check recent configuration or deployment changes near the incident window.',
                ],
          possibleSolutions: [
            'Ensure structured JSON logging includes trace IDs, error codes, and explicit service names.',
          ],
          preventionSteps: [
            'Configure automated alerts on unexpected error-rate increases.',
          ],
        },
      ];

  const missingInformation = collectMissingInformation(entries, summary, chains, traceGroups);

  const diagnosisStatus: DiagnosisStatus =
    totalProblemCount === 0
      ? 'inconclusive'
      : primary && supportingEvidence.length >= 2
        ? 'probable'
        : 'inconclusive';

  const confidenceScore =
    totalProblemCount === 0
      ? 55
      : primary
        ? Math.min(78, 48 + primaryMatch.matchCount * 3)
        : 38;

  const uncertaintyNote =
    diagnosisStatus === 'inconclusive'
      ? totalProblemCount === 0
        ? 'No failure events were detected to diagnose. If an incident occurred, upload logs covering the exact failure window or additional services.'
        : 'Insufficient deterministic signature evidence to identify a probable root cause. Treat findings as starting clues and review the missing information below.'
      : 'Derived from local deterministic pattern matching without LLM synthesis. Root cause is probable, not confirmed; verify hypotheses against source code, traces, and infrastructure metrics.';

  const rawReport: Omit<RootCauseReport, 'mode' | 'modelName' | 'generatedAt'> = {
    diagnosisStatus,
    uncertaintyNote,
    executiveSummary:
      totalProblemCount === 0
        ? `Analyzed ${summary.totalEntries} log entries (${summary.formatDetection?.label ?? 'unknown format'}). No ERROR, CRITICAL, or FATAL events were found (${summary.severityCounts.WARNING} warnings).`
        : primary
          ? `Analyzed ${summary.totalEntries} log entries and identified ${totalProblemCount} failure event(s) dominated by ${primary.title.toLowerCase()}${affectedServices.length > 0 ? ` across ${affectedServices.slice(0, 3).join(', ')}` : ''}.`
          : `Analyzed ${summary.totalEntries} log entries and identified ${totalProblemCount} error/critical event(s) concentrated around ${topCluster ? `"${redactText(topCluster.sampleMessage.slice(0, 120))}" (L${topCluster.sampleLines[0]})` : 'multiple entries'}.`,
    relatedErrors: clusters
      .slice(0, 6)
      .map(
        (c) =>
          `[${c.level}] ${c.count}x (${c.percentage}%) · ${c.services.slice(0, 2).join(', ')} · L${c.sampleLines[0]}: ${redactText(c.sampleMessage.slice(0, 130))}`
      ),
    triggerEvent:
      chains[0]?.precedingEvents[0]
        ? `L${chains[0].precedingEvents[0].lineNumber} [${chains[0].precedingEvents[0].level}] (${chains[0].precedingEvents[0].service}): ${redactText(chains[0].precedingEvents[0].message.slice(0, 160))}`
        : summary.firstFailure
          ? `L${summary.firstFailure.lineNumber} [${summary.firstFailure.level}]: ${redactText(summary.firstFailure.message.slice(0, 160))}`
          : 'No clear failure trigger detected in the uploaded logs.',
    probableRootCause: primary
      ? primary.rootCause
      : totalProblemCount === 0
        ? 'No application failure detected in the analyzed log window.'
        : 'Undetermined from deterministic rules alone; inspect the earliest error and top recurring cluster.',
    confirmedObservations,
    hypotheses,
    supportingEvidence,
    chronologicalSequence,
    potentialImpact,
    debuggingSteps: specificDebuggingSteps.slice(0, 8),
    alternativeCauses:
      secondary.length > 0
        ? secondary.map((s) => `${s.title}: ${s.rootCause}`)
        : [
            'Recent configuration, secret, or environment variable change not recorded in these logs.',
            'External dependency or infrastructure degradation occurring outside the captured log stream.',
          ],
    missingInformation,
    confidence: {
      level: confidenceScore >= 75 ? 'High' : confidenceScore >= 45 ? 'Medium' : 'Low',
      score: confidenceScore,
      rationale:
        'Generated by deterministic local pattern matching without external LLM reasoning; verify hypotheses against source code and infrastructure metrics.',
    },
    recommendations,
  };

  return verifyAndGroundReport(rawReport, entries, summary, {
    mode: 'local-heuristic',
    modelName: 'Local Rule-Based Engine',
    notice:
      notice ??
      'Local Rule-Based Analysis Mode active (Gemini API key is not configured). Results are derived from deterministic regex patterns and statistical correlation.',
  });
}
