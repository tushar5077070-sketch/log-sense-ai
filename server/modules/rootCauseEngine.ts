import type {
  AnomalySpike,
  CorrelationChain,
  ErrorCluster,
  LogSummaryStats,
  ParsedLogEntry,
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
  representativeEntriesText: string;
  validLineNumbers: Set<number>;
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

  const summaryText = [
    `File: ${sanitizeForPromptEvidence(fileName)}`,
    `Total Parsed Entries: ${summary.totalEntries} (Raw Lines: ${summary.totalRawLines})`,
    `Severity Counts: FATAL=${summary.severityCounts.FATAL}, CRITICAL=${summary.severityCounts.CRITICAL}, ERROR=${summary.severityCounts.ERROR}, WARNING=${summary.severityCounts.WARNING}, INFO=${summary.severityCounts.INFO}, DEBUG=${summary.severityCounts.DEBUG}`,
    `Error Rate: ${summary.errorRatePercent}%`,
    `Time Window: ${summary.timeRange.start ?? 'N/A'} to ${summary.timeRange.end ?? 'N/A'} (Duration: ${summary.timeRange.durationLabel})`,
    `Services Observed: ${summary.services.slice(0, 10).map((s) => `${s.name} (${s.count} logs, ${s.errorCount} errors)`).join(', ')}`,
    summary.firstFailure
      ? `First Failure: Line ${summary.firstFailure.lineNumber} [${summary.firstFailure.level}] (${summary.firstFailure.timestamp ?? 'no-ts'}) ${sanitizeForPromptEvidence(redactText(summary.firstFailure.message))}`
      : 'First Failure: None detected',
  ].join('\n');

  const topErrorClustersText =
    clusters.length > 0
      ? clusters
          .slice(0, 12)
          .map(
            (c, i) =>
              `${i + 1}. [${c.level}] (${c.count}x, ${c.percentage}%, ${c.similarityGroup}) Services=[${c.services.join(', ')}] Lines=[${c.sampleLines.slice(0, 5).join(', ')}] Sample="${sanitizeForPromptEvidence(redactText(c.sampleMessage.slice(0, 220)))}"`
          )
          .join('\n')
      : 'No recurring ERROR or WARNING clusters detected.';

  const flaggedAnomalies = anomalies.filter((a) => a.isAnomaly);
  const anomaliesText =
    flaggedAnomalies.length > 0
      ? flaggedAnomalies
          .slice(0, 8)
          .map(
            (a) =>
              `- Bucket ${a.bucketLabel}: ${a.errorCount + a.criticalCount} errors/criticals vs baseline avg ${a.baselineAvg} (zScore=${a.zScore})${a.topErrorTemplate ? `, top="${sanitizeForPromptEvidence(redactText(a.topErrorTemplate.slice(0, 140)))}"` : ''}`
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
                return `    - L${p.lineNumber} [${p.level}] (${p.service}${p.deltaSeconds !== null ? `, -${p.deltaSeconds}s` : ''}): ${sanitizeForPromptEvidence(redactText(p.message.slice(0, 160)))}`;
              })
              .join('\n');
            return `Chain ${ch.id} (confidence=${ch.confidenceScore}%):\n  Anchor L${ch.failureLine} [${ch.failureLevel}] (${ch.failureService} @ ${ch.failureTimestamp ?? 'N/A'}): ${sanitizeForPromptEvidence(redactText(ch.failureMessage))}\n  Preceding Signals:\n${preLines || '    - None'}`;
          })
          .join('\n\n')
      : 'No multi-step correlation chains detected.';

  // Collect high-signal lines (FATAL, CRITICAL, ERROR, WARNING) capped at 40 entries
  const selectedEntries: ParsedLogEntry[] = [];
  const seenLines = new Set<number>();

  const addEntry = (e: ParsedLogEntry) => {
    if (seenLines.has(e.lineNumber) || selectedEntries.length >= 45) return;
    seenLines.add(e.lineNumber);
    validLineNumbers.add(e.lineNumber);
    selectedEntries.push(e);
  };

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
    .map((e) => {
      const msg = sanitizeForPromptEvidence(redactText(e.message.slice(0, 260)));
      const stack = e.stackTrace
        ? `\n    Stack: ${sanitizeForPromptEvidence(redactText(e.stackTrace.split('\n').slice(0, 3).join(' | ').slice(0, 260)))}`
        : '';
      return `L${e.lineNumber} | ${e.timestamp ?? 'NO_TS'} | ${e.level} | ${e.service} | ${msg}${stack}`;
    })
    .join('\n');

  return {
    fileName,
    summaryText,
    topErrorClustersText,
    anomaliesText,
    correlationChainsText,
    representativeEntriesText,
    validLineNumbers,
  };
}

interface HeuristicRule {
  id: string;
  title: string;
  regex: RegExp;
  rootCause: string;
  explanation: string;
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

  const combinedText = problemEntries
    .slice(0, 300)
    .map((e) => `${e.message} ${e.stackTrace ?? ''}`)
    .join('\n');

  const matchedRules = LOCAL_RULES.map((rule) => {
    const matches = problemEntries.filter((e) =>
      rule.regex.test(`${e.message} ${e.stackTrace ?? ''}`)
    );
    return { rule, matchCount: matches.length };
  })
    .filter((m) => m.matchCount > 0)
    .sort((a, b) => b.matchCount - a.matchCount);

  const primary = matchedRules[0]?.rule;
  const secondary = matchedRules.slice(1, 3).map((m) => m.rule);

  const totalProblemCount =
    summary.severityCounts.FATAL +
    summary.severityCounts.CRITICAL +
    summary.severityCounts.ERROR;

  const topCluster = clusters[0];
  const spikeBuckets = anomalies.filter((a) => a.isAnomaly);

  const supportingEvidence: SupportingEvidenceItem[] = problemEntries
    .slice(0, 6)
    .map((e) => ({
      lineNumber: e.lineNumber,
      timestamp: e.timestamp ?? 'No timestamp',
      level: e.level,
      excerpt: redactText(e.message.slice(0, 220)),
      relevance:
        e.level === 'FATAL' || e.level === 'CRITICAL'
          ? 'Critical/Fatal failure event'
          : 'Recurring error or warning signal',
    }));

  const confirmedObservations: string[] = [
    `Parsed ${summary.totalEntries} log entries across ${summary.services.length} service(s) (${totalProblemCount} errors/criticals, ${summary.severityCounts.WARNING} warnings).`,
  ];

  if (summary.firstFailure) {
    confirmedObservations.push(
      `First recorded failure occurred at line ${summary.firstFailure.lineNumber} [${summary.firstFailure.level}]: "${redactText(summary.firstFailure.message.slice(0, 140))}".`
    );
  }
  if (topCluster) {
    confirmedObservations.push(
      `Most frequent pattern occurred ${topCluster.count} time(s) (${topCluster.percentage}% of problem events): "${redactText(topCluster.sampleMessage.slice(0, 140))}".`
    );
  }
  if (spikeBuckets.length > 0) {
    confirmedObservations.push(
      `Detected ${spikeBuckets.length} abnormal error-rate spike(s), peaking at ${spikeBuckets[0].bucketLabel} (z-score ${spikeBuckets[0].zScore}).`
    );
  }

  const hypotheses: string[] = [];
  if (primary) {
    hypotheses.push(
      `Pattern matching indicates "${primary.title}" is a primary contributor based on ${matchedRules[0].matchCount} matching log entries.`
    );
  } else if (totalProblemCount === 0) {
    hypotheses.push('No fatal or error conditions were detected in the uploaded log file.');
  } else {
    hypotheses.push(
      'Errors do not match a single built-in signature; an application-specific logic or configuration defect may be responsible.'
    );
  }
  if (chains.length > 0 && chains[0].precedingEvents.length > 0) {
    const firstPre = chains[0].precedingEvents[0];
    hypotheses.push(
      `Preceding warning/error at line ${firstPre.lineNumber} (${firstPre.service}) may have triggered the failure at line ${chains[0].failureLine}.`
    );
  }

  const recommendations: RecommendationItem[] = primary
    ? [
        {
          title: primary.title,
          explanation: primary.explanation,
          debuggingSteps: primary.debuggingSteps,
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
              ? 'Local rule engine detected errors that require contextual inspection of the highlighted lines.'
              : 'Logs appear healthy with no critical error bursts.',
          debuggingSteps: [
            'Review the earliest error line in Log Explorer and inspect surrounding context.',
            'Check recent configuration or deployment changes near the incident start time.',
          ],
          possibleSolutions: [
            'Enable structured JSON logging with trace IDs to correlate multi-step failures.',
          ],
          preventionSteps: [
            'Configure automated threshold alerts on error rate increases.',
          ],
        },
      ];

  const confidenceScore =
    totalProblemCount === 0
      ? 85
      : primary
        ? Math.min(82, 52 + matchedRules[0].matchCount * 3)
        : 45;
  const confidenceLevel = confidenceScore >= 75 ? 'Medium' : 'Low';

  // Touch combinedText to avoid unused variable warnings if refactored
  void combinedText;

  return {
    mode: 'local-heuristic',
    modelName: 'Local Rule-Based Engine',
    generatedAt: new Date().toISOString(),
    notice:
      notice ??
      'Local Rule-Based Analysis Mode active (Gemini API key is not configured). Results are derived from deterministic regex patterns and statistical correlation.',
    executiveSummary:
      totalProblemCount === 0
        ? `Analyzed ${summary.totalEntries} log entries. No ERROR, CRITICAL, or FATAL events were found (${summary.severityCounts.WARNING} warnings).`
        : primary
          ? `Analyzed ${summary.totalEntries} log entries and identified ${totalProblemCount} failures dominated by ${primary.title.toLowerCase()} across ${summary.services.map((s) => s.name).slice(0, 3).join(', ')}.`
          : `Analyzed ${summary.totalEntries} log entries and identified ${totalProblemCount} error/critical events concentrated around ${topCluster ? redactText(topCluster.sampleMessage.slice(0, 120)) : 'multiple services'}.`,
    relatedErrors: clusters
      .slice(0, 5)
      .map((c) => `[${c.level}] ${redactText(c.sampleMessage.slice(0, 140))} (${c.count}x)`),
    triggerEvent:
      chains[0]?.precedingEvents[0]
        ? `Line ${chains[0].precedingEvents[0].lineNumber} [${chains[0].precedingEvents[0].level}]: ${redactText(chains[0].precedingEvents[0].message.slice(0, 160))}`
        : summary.firstFailure
          ? `Line ${summary.firstFailure.lineNumber} [${summary.firstFailure.level}]: ${redactText(summary.firstFailure.message.slice(0, 160))}`
          : 'No clear failure trigger detected in the uploaded logs.',
    probableRootCause: primary
      ? primary.rootCause
      : totalProblemCount === 0
        ? 'No application failure detected in the analyzed log window.'
        : 'Uncategorized application error pattern; inspect the top error cluster and preceding correlation chain.',
    confirmedObservations,
    hypotheses,
    supportingEvidence,
    alternativeCauses:
      secondary.length > 0
        ? secondary.map((s) => `${s.title}: ${s.rootCause}`)
        : [
            'Recent configuration or environment variable change not directly logged.',
            'External dependency degradation occurring outside the captured log stream.',
          ],
    confidence: {
      level: confidenceLevel,
      score: confidenceScore,
      rationale:
        'Generated by deterministic local pattern matching without external LLM reasoning; verify hypotheses against source code and infrastructure metrics.',
    },
    recommendations,
  };
}
