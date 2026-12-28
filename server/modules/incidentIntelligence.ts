import type {
  HistoricalAnalytics,
  HistoricalIncidentMatch,
  IncidentCategory,
  IncidentComparison,
  InvestigationRecord,
  InvestigationStatus,
  MatchVerdict,
  RecurringErrorSummary,
  SimilaritySignalBreakdown,
} from '../../src/types/logsense.ts';

export const INCIDENT_CATEGORIES: IncidentCategory[] = [
  'Database',
  'Memory & Performance',
  'Network & Connectivity',
  'Authentication & Security',
  'Configuration',
  'Dependency / Timeout',
  'Resource Exhaustion',
  'Application Error',
  'Uncategorized',
];

export interface StoredMatchVerification {
  sourceInvestigationId: string;
  targetInvestigationId: string;
  verdict: MatchVerdict;
  note: string | null;
  verifiedBy: string | null;
  verifiedAt: string;
}

export interface IncidentFingerprintSource {
  id: string;
  fileName: string;
  createdAt: string;
  status: InvestigationStatus;
  category: IncidentCategory;
  totalEntries: number;
  errorCount: number;
  criticalCount: number;
  warningCount: number;
  durationLabel: string;
  probableRootCause: string;
  verifiedRootCause: string | null;
  approvedResolution: string | null;
  resolvedAt: string | null;
  templates: Array<{ template: string; count: number; services: string[] }>;
  errorCodes: string[];
  services: string[];
  exceptionTypes: string[];
}

const CATEGORY_RULES: Array<{ category: IncidentCategory; patterns: RegExp[] }> = [
  {
    category: 'Database',
    patterns: [
      /\b(postgres|postgresql|mysql|mariadb|sqlite|mongodb|redis|sql|database|db-pool|deadlock|40p01|connection\s+pool|too\s+many\s+connections|econnrefused.*5432|query\s+timeout|foreign\s+key|migration)\b/i,
    ],
  },
  {
    category: 'Memory & Performance',
    patterns: [
      /\b(oom|out\s+of\s+memory|heap|gc\s+pause|garbage\s+collect|memory\s+leak|enomem|sigkill|slow\s+query|high\s+latency|latency\s+spike|cpu\s+throttl|event\s+loop\s+lag)\b/i,
    ],
  },
  {
    category: 'Network & Connectivity',
    patterns: [
      /\b(dns|econnreset|econnrefused|ehostunreach|enetunreach|socket\s+hang|tls|ssl|handshake|certificate|packet\s+loss|network|firewall|route|bad\s+gateway|http_502)\b/i,
    ],
  },
  {
    category: 'Authentication & Security',
    patterns: [
      /\b(unauthori[sz]ed|forbidden|invalid\s+token|jwt|oauth|auth|login\s+failed|permission\s+denied|access\s+denied|csrf|signature\s+mismatch|expired\s+credential|401|403|api[_\s]?key)\b/i,
    ],
  },
  {
    category: 'Configuration',
    patterns: [
      /\b(env\s+var|missing\s+config|invalid\s+config|configuration|misconfig|syntax\s+error|cannot\s+find\s+module|enoent|flag\s+not\s+found|port\s+already\s+in\s+use|eaddrinuse)\b/i,
    ],
  },
  {
    category: 'Dependency / Timeout',
    patterns: [
      /\b(timeout|timed\s*out|upstream|downstream|circuit\s+breaker|503|504|service\s+unavailable|gateway\s+timeout|rate\s+limit|429|retry\s+exhausted|backoff|stripe|webhook|third[- ]party)\b/i,
    ],
  },
  {
    category: 'Resource Exhaustion',
    patterns: [
      /\b(disk\s+full|enospc|inode|quota|emfile|too\s+many\s+open\s+files|thread\s+pool|queue\s+full|buffer\s+overflow|saturation|exhausted)\b/i,
    ],
  },
  {
    category: 'Application Error',
    patterns: [
      /\b(typeerror|referenceerror|nullpointer|undefined\s+is\s+not|exception|unhandled|panic|segfault|traceback|assertion|indexerror|keyerror|500|internal\s+server\s+error)\b/i,
    ],
  },
];

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'with', 'from', 'that', 'this', 'have', 'been', 'were',
  'when', 'into', 'over', 'after', 'before', 'during', 'under', 'line', 'logs',
  'error', 'failed', 'failure', 'warning', 'critical', 'fatal', 'info', 'service',
  'application', 'detected', 'observed', 'num', 'id', 'ip', 'ts', 'uuid', 'url',
]);

function tokenize(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/<[a-z_]+>/g, ' ')
    .replace(/[^a-z0-9_]+/g, ' ')
    .split(/\s+/)
    .filter((w) => w.length >= 3 && !STOP_WORDS.has(w));
}

function jaccardSimilarity(a: string[], b: string[]): number {
  const setA = new Set(a.map((s) => s.toLowerCase()).filter(Boolean));
  const setB = new Set(b.map((s) => s.toLowerCase()).filter(Boolean));
  if (setA.size === 0 && setB.size === 0) return -1; // Signal unavailable
  if (setA.size === 0 || setB.size === 0) return 0;
  let intersection = 0;
  for (const item of setA) {
    if (setB.has(item)) intersection += 1;
  }
  const union = setA.size + setB.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

function buildTfIdfVector(
  tokens: string[],
  idfMap: Map<string, number>
): Map<string, number> {
  const tf = new Map<string, number>();
  for (const t of tokens) tf.set(t, (tf.get(t) ?? 0) + 1);
  const vec = new Map<string, number>();
  const denom = Math.max(1, tokens.length);
  for (const [t, count] of tf.entries()) {
    vec.set(t, (count / denom) * (idfMap.get(t) ?? 1));
  }
  return vec;
}

function cosineSimilarity(a: Map<string, number>, b: Map<string, number>): number {
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (const [k, va] of a.entries()) {
    normA += va * va;
    const vb = b.get(k);
    if (vb !== undefined) dot += va * vb;
  }
  for (const vb of b.values()) normB += vb * vb;
  if (normA === 0 || normB === 0) return 0;
  return dot / (Math.sqrt(normA) * Math.sqrt(normB));
}

function extractExceptionTypes(texts: string[]): string[] {
  const found = new Set<string>();
  const re = /\b([A-Z][a-zA-Z0-9]*(?:Error|Exception|Panic|Fault|Timeout|Failure))\b/g;
  for (const text of texts) {
    for (const m of text.matchAll(re)) {
      if (m[1].length >= 5 && m[1].length <= 42) {
        found.add(m[1]);
      }
    }
  }
  return Array.from(found).slice(0, 12);
}

/**
 * Automatically classifies an investigation into a clean incident category
 * using weighted evidence across root cause, error clusters, codes, and services.
 */
export function categorizeIncident(record: Pick<
  InvestigationRecord,
  'fileName' | 'rootCauseReport' | 'errorClusters' | 'summary' | 'logEntries'
>): IncidentCategory {
  const corpusParts = [
    record.fileName,
    record.rootCauseReport?.probableRootCause ?? '',
    record.rootCauseReport?.triggerEvent ?? '',
    ...(record.errorClusters ?? []).slice(0, 12).map((c) => `${c.template} ${c.sampleMessage} ${c.services.join(' ')}`),
    ...(record.logEntries ?? [])
      .filter((e) => e.level === 'ERROR' || e.level === 'CRITICAL' || e.level === 'FATAL')
      .slice(0, 30)
      .map((e) => `${e.service} ${e.errorCode ?? ''} ${e.message}`),
  ];
  const corpus = corpusParts.join(' ');

  let bestCategory: IncidentCategory = 'Uncategorized';
  let bestScore = 0;

  for (const rule of CATEGORY_RULES) {
    let score = 0;
    for (const pattern of rule.patterns) {
      const global = new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`);
      const hits = corpus.match(global);
      if (hits) score += hits.length;
    }
    if (score > bestScore) {
      bestScore = score;
      bestCategory = rule.category;
    }
  }

  return bestScore > 0 ? bestCategory : 'Uncategorized';
}

export function extractFingerprintSource(
  record: InvestigationRecord,
  overrides?: {
    category?: IncidentCategory;
    verifiedRootCause?: string | null;
    approvedResolution?: string | null;
    resolvedAt?: string | null;
  }
): IncidentFingerprintSource {
  const errorCodes = Array.from(
    new Set(
      record.logEntries
        .map((e) => e.errorCode)
        .filter((c): c is string => Boolean(c && c.trim()))
    )
  ).slice(0, 20);

  const problemServices = Array.from(
    new Set([
      ...record.errorClusters.flatMap((c) => c.services),
      ...record.summary.services
        .filter((s) => s.errorCount > 0)
        .map((s) => s.name),
    ])
  ).filter((s) => s && s !== 'unknown');

  const exceptionTypes = extractExceptionTypes([
    ...record.errorClusters.slice(0, 15).map((c) => c.sampleMessage),
    ...record.logEntries
      .filter((e) => Boolean(e.stackTrace))
      .slice(0, 20)
      .map((e) => e.stackTrace ?? ''),
  ]);

  const errorCount = record.summary.severityCounts.ERROR;
  const criticalCount =
    record.summary.severityCounts.CRITICAL + record.summary.severityCounts.FATAL;
  const warningCount = record.summary.severityCounts.WARNING;

  return {
    id: record.id,
    fileName: record.fileName,
    createdAt: record.createdAt,
    status: record.status,
    category: overrides?.category ?? record.category ?? categorizeIncident(record),
    totalEntries: record.summary.totalEntries,
    errorCount,
    criticalCount,
    warningCount,
    durationLabel: record.summary.timeRange.durationLabel,
    probableRootCause: record.rootCauseReport.probableRootCause,
    verifiedRootCause: overrides?.verifiedRootCause ?? record.knowledge?.verifiedRootCause ?? null,
    approvedResolution: overrides?.approvedResolution ?? record.knowledge?.approvedResolution ?? null,
    resolvedAt: overrides?.resolvedAt ?? record.knowledge?.resolvedAt ?? null,
    templates: record.errorClusters.slice(0, 20).map((c) => ({
      template: c.template,
      count: c.count,
      services: c.services,
    })),
    errorCodes,
    services: problemServices,
    exceptionTypes,
  };
}

function computeSeverityProfileSimilarity(
  a: IncidentFingerprintSource,
  b: IncidentFingerprintSource
): number {
  const vecA = [
    a.warningCount / Math.max(1, a.totalEntries),
    a.errorCount / Math.max(1, a.totalEntries),
    a.criticalCount / Math.max(1, a.totalEntries),
  ];
  const vecB = [
    b.warningCount / Math.max(1, b.totalEntries),
    b.errorCount / Math.max(1, b.totalEntries),
    b.criticalCount / Math.max(1, b.totalEntries),
  ];
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < 3; i++) {
    dot += vecA[i] * vecB[i];
    normA += vecA[i] * vecA[i];
    normB += vecB[i] * vecB[i];
  }
  if (normA === 0 || normB === 0) return 0;
  return dot / (Math.sqrt(normA) * Math.sqrt(normB));
}

/**
 * Computes multi-signal similarity between a current incident and candidate
 * historical incidents using TF-IDF template similarity, error-code overlap,
 * service overlap, and failure signature/category alignment.
 * Never claims two incidents are identical solely from text similarity.
 */
export function findSimilarIncidentMatches(
  source: IncidentFingerprintSource,
  candidates: IncidentFingerprintSource[],
  verifications: StoredMatchVerification[] = [],
  options: { minScore?: number; limit?: number } = {}
): HistoricalIncidentMatch[] {
  const minScore = options.minScore ?? 25;
  const limit = options.limit ?? 8;

  const filteredCandidates = candidates.filter((c) => c.id !== source.id);
  if (filteredCandidates.length === 0) return [];

  // Build corpus IDF across source + candidates for template similarity
  const docTokensList = [source, ...filteredCandidates].map((item) => {
    const text = [
      item.verifiedRootCause ?? '',
      item.probableRootCause,
      ...item.templates.slice(0, 12).map((t) => t.template),
      ...item.exceptionTypes,
    ].join(' ');
    return tokenize(text);
  });

  const df = new Map<string, number>();
  for (const tokens of docTokensList) {
    for (const unique of new Set(tokens)) {
      df.set(unique, (df.get(unique) ?? 0) + 1);
    }
  }
  const docCount = docTokensList.length;
  const idfMap = new Map<string, number>();
  for (const [term, freq] of df.entries()) {
    idfMap.set(term, Math.log((docCount + 1) / (freq + 1)) + 1);
  }

  const sourceVec = buildTfIdfVector(docTokensList[0], idfMap);
  const sourceTemplateSet = new Set(source.templates.map((t) => t.template));
  const sourceServicesSet = new Set(source.services.map((s) => s.toLowerCase()));
  const sourceCodesSet = new Set(source.errorCodes.map((c) => c.toLowerCase()));

  const verificationMap = new Map<string, StoredMatchVerification>();
  for (const v of verifications) {
    if (v.sourceInvestigationId === source.id) {
      verificationMap.set(v.targetInvestigationId, v);
    } else if (v.targetInvestigationId === source.id && !verificationMap.has(v.sourceInvestigationId)) {
      verificationMap.set(v.sourceInvestigationId, v);
    }
  }

  const results: HistoricalIncidentMatch[] = [];

  for (let i = 0; i < filteredCandidates.length; i++) {
    const target = filteredCandidates[i];
    const targetVec = buildTfIdfVector(docTokensList[i + 1], idfMap);

    const templateCosine = cosineSimilarity(sourceVec, targetVec);
    const templateScore = Math.round(Math.min(1, templateCosine) * 100);

    const codeJacc = jaccardSimilarity(source.errorCodes, target.errorCodes);
    const serviceJacc = jaccardSimilarity(source.services, target.services);
    const excJacc = jaccardSimilarity(source.exceptionTypes, target.exceptionTypes);
    const sevCos = computeSeverityProfileSimilarity(source, target);
    const sameCategory =
      source.category !== 'Uncategorized' &&
      target.category !== 'Uncategorized' &&
      source.category === target.category;

    // Rebalance weights gracefully when error codes or services aren't present
    let weightSum = 0.35 + 0.25;
    let weighted = 0.35 * templateCosine;

    let errorCodeScore = 0;
    if (codeJacc >= 0) {
      weightSum += 0.2;
      weighted += 0.2 * codeJacc;
      errorCodeScore = Math.round(codeJacc * 100);
    }

    let serviceScore = 0;
    if (serviceJacc >= 0) {
      weightSum += 0.2;
      weighted += 0.2 * serviceJacc;
      serviceScore = Math.round(serviceJacc * 100);
    }

    const sigParts: number[] = [sevCos];
    if (excJacc >= 0) sigParts.push(excJacc);
    if (source.category !== 'Uncategorized' && target.category !== 'Uncategorized') {
      sigParts.push(sameCategory ? 1 : 0);
    }
    const sigNorm = sigParts.reduce((a, b) => a + b, 0) / Math.max(1, sigParts.length);
    const signatureScore = Math.round(sigNorm * 100);
    weighted += 0.25 * sigNorm;

    const compositeScore = Math.round(Math.min(1, weighted / Math.max(0.01, weightSum)) * 100);

    const verification = verificationMap.get(target.id);
    const verdict: MatchVerdict = verification?.verdict ?? 'unverified';

    // Always include engineer-verified matches even if score shifted
    if (compositeScore < minScore && verdict === 'unverified') {
      continue;
    }

    const sharedTemplates = target.templates
      .map((t) => t.template)
      .filter((tpl) => sourceTemplateSet.has(tpl))
      .slice(0, 6);
    const sharedErrorCodes = target.errorCodes.filter((c) => sourceCodesSet.has(c.toLowerCase()));
    const sharedServices = target.services.filter((s) => sourceServicesSet.has(s.toLowerCase()));

    // Highlight honest divergences so engineers never assume similar text = identical cause
    const divergenceNotes: string[] = [];
    if (templateScore >= 55 && sharedServices.length === 0 && (source.services.length > 0 || target.services.length > 0)) {
      divergenceNotes.push(
        'Error wording overlaps, but affected services differ — verify whether these share an underlying dependency.'
      );
    }
    if (codeJacc === 0 && source.errorCodes.length > 0 && target.errorCodes.length > 0) {
      divergenceNotes.push('Extracted error codes do not match between these incidents.');
    }
    if (source.category !== target.category) {
      divergenceNotes.push(`Categorized differently (${source.category} vs ${target.category}).`);
    }
    if (
      source.errorCodes.length === 0 &&
      target.errorCodes.length === 0 &&
      source.services.length === 0 &&
      target.services.length === 0
    ) {
      divergenceNotes.push('Limited structured metadata (no error codes or services) — comparison relies mostly on message text.');
    }

    const confidenceLabel: HistoricalIncidentMatch['confidenceLabel'] =
      compositeScore >= 72
        ? 'Strong match (verify)'
        : compositeScore >= 45
          ? 'Potential match'
          : 'Weak resemblance';

    const signals: SimilaritySignalBreakdown = {
      templateScore,
      errorCodeScore,
      serviceScore,
      signatureScore,
      compositeScore,
    };

    const isRegression =
      target.status === 'resolved' &&
      verdict !== 'rejected' &&
      (verdict === 'confirmed' || verdict === 'related' || compositeScore >= 45);

    results.push({
      targetId: target.id,
      fileName: target.fileName,
      createdAt: target.createdAt,
      status: target.status,
      category: target.category,
      errorCount: target.errorCount,
      criticalCount: target.criticalCount,
      warningCount: target.warningCount,
      probableRootCause: target.probableRootCause,
      verifiedRootCause: target.verifiedRootCause,
      approvedResolution: target.approvedResolution,
      resolvedAt: target.resolvedAt,
      confidenceLabel,
      signals,
      sharedTemplates,
      sharedErrorCodes,
      sharedServices,
      divergenceNotes,
      isRegression,
      verdict,
      verificationNote: verification?.note ?? null,
      verifiedBy: verification?.verifiedBy ?? null,
      verifiedAt: verification?.verifiedAt ?? null,
    });
  }

  const verdictBoost: Record<MatchVerdict, number> = {
    confirmed: 30,
    related: 15,
    unverified: 0,
    rejected: -100,
  };

  return results
    .sort(
      (a, b) =>
        b.signals.compositeScore + verdictBoost[b.verdict] -
        (a.signals.compositeScore + verdictBoost[a.verdict])
    )
    .slice(0, limit);
}

/**
 * Builds a structured side-by-side comparison between two investigations,
 * highlighting shared vs divergent templates, services, error codes, and knowledge.
 */
export function buildIncidentComparison(
  source: IncidentFingerprintSource,
  target: IncidentFingerprintSource,
  verifications: StoredMatchVerification[] = []
): IncidentComparison {
  const [computedMatch] = findSimilarIncidentMatches(source, [target], verifications, {
    minScore: 0,
    limit: 1,
  });

  const srcTemplates = new Set(source.templates.map((t) => t.template));
  const tgtTemplates = new Set(target.templates.map((t) => t.template));
  const srcServices = new Set(source.services);
  const tgtServices = new Set(target.services);
  const srcCodes = new Set(source.errorCodes);
  const tgtCodes = new Set(target.errorCodes);

  const sharedTemplates = Array.from(srcTemplates).filter((t) => tgtTemplates.has(t)).slice(0, 8);
  const onlyInSourceTemplates = Array.from(srcTemplates).filter((t) => !tgtTemplates.has(t)).slice(0, 6);
  const onlyInTargetTemplates = Array.from(tgtTemplates).filter((t) => !srcTemplates.has(t)).slice(0, 6);

  const onlyInSourceServices = source.services.filter((s) => !tgtServices.has(s));
  const onlyInTargetServices = target.services.filter((s) => !srcServices.has(s));
  const onlyInSourceCodes = source.errorCodes.filter((c) => !tgtCodes.has(c));
  const onlyInTargetCodes = target.errorCodes.filter((c) => !srcCodes.has(c));

  const cautionNote =
    computedMatch.verdict === 'confirmed'
      ? 'An engineer confirmed these two incidents share a related underlying cause.'
      : computedMatch.verdict === 'rejected'
        ? 'An engineer marked these incidents as distinct despite any overlapping symptoms.'
        : 'Similarity scores compare error templates, error codes, services, and failure signatures. Similar text alone does not guarantee the same root cause — verify before applying an earlier resolution.';

  return {
    source: {
      id: source.id,
      fileName: source.fileName,
      createdAt: source.createdAt,
      status: source.status,
      category: source.category,
      totalEntries: source.totalEntries,
      errorCount: source.errorCount,
      criticalCount: source.criticalCount,
      warningCount: source.warningCount,
      durationLabel: source.durationLabel,
      probableRootCause: source.probableRootCause,
      verifiedRootCause: source.verifiedRootCause,
      approvedResolution: source.approvedResolution,
      services: source.services,
      errorCodes: source.errorCodes,
    },
    target: {
      id: target.id,
      fileName: target.fileName,
      createdAt: target.createdAt,
      status: target.status,
      category: target.category,
      totalEntries: target.totalEntries,
      errorCount: target.errorCount,
      criticalCount: target.criticalCount,
      warningCount: target.warningCount,
      durationLabel: target.durationLabel,
      probableRootCause: target.probableRootCause,
      verifiedRootCause: target.verifiedRootCause,
      approvedResolution: target.approvedResolution,
      resolvedAt: target.resolvedAt,
      services: target.services,
      errorCodes: target.errorCodes,
    },
    match: computedMatch,
    sharedTemplates,
    onlyInSourceTemplates,
    onlyInTargetTemplates,
    onlyInSourceServices,
    onlyInTargetServices,
    onlyInSourceCodes,
    onlyInTargetCodes,
    cautionNote,
  };
}

/**
 * Computes real Historical Investigation Analytics from persisted SQLite snapshots
 * strictly scoped to the caller's user and organisation boundary.
 */
export function buildHistoricalAnalytics(
  snapshots: IncidentFingerprintSource[],
  verifications: StoredMatchVerification[] = []
): HistoricalAnalytics {
  const categoryMap = new Map<
    IncidentCategory,
    { count: number; resolvedCount: number; errorCount: number; criticalCount: number }
  >();
  const serviceMap = new Map<string, { incidentCount: number; totalErrors: number }>();
  const templateMap = new Map<
    string,
    {
      incidentIds: Set<string>;
      totalOccurrences: number;
      services: Set<string>;
      categories: Set<IncidentCategory>;
      hasApprovedResolution: boolean;
      lastSeenAt: string;
    }
  >();
  const dayMap = new Map<string, { total: number; resolved: number; critical: number }>();

  let openCount = 0;
  let investigatingCount = 0;
  let resolvedCount = 0;
  let verifiedRootCauseCount = 0;
  let approvedResolutionCount = 0;
  const resolutionDurationsHours: number[] = [];

  for (const snap of snapshots) {
    if (snap.status === 'open') openCount += 1;
    else if (snap.status === 'investigating') investigatingCount += 1;
    else if (snap.status === 'resolved') resolvedCount += 1;

    if (snap.verifiedRootCause) verifiedRootCauseCount += 1;
    if (snap.approvedResolution) approvedResolutionCount += 1;

    if (snap.status === 'resolved' && snap.resolvedAt) {
      const start = Date.parse(snap.createdAt);
      const end = Date.parse(snap.resolvedAt);
      if (!Number.isNaN(start) && !Number.isNaN(end) && end >= start) {
        resolutionDurationsHours.push((end - start) / (1000 * 60 * 60));
      }
    }

    const cat = categoryMap.get(snap.category) ?? {
      count: 0,
      resolvedCount: 0,
      errorCount: 0,
      criticalCount: 0,
    };
    cat.count += 1;
    if (snap.status === 'resolved') cat.resolvedCount += 1;
    cat.errorCount += snap.errorCount;
    cat.criticalCount += snap.criticalCount;
    categoryMap.set(snap.category, cat);

    for (const svc of snap.services) {
      const entry = serviceMap.get(svc) ?? { incidentCount: 0, totalErrors: 0 };
      entry.incidentCount += 1;
      entry.totalErrors += snap.errorCount;
      serviceMap.set(svc, entry);
    }

    for (const tpl of snap.templates) {
      const key = tpl.template.trim();
      if (!key) continue;
      const entry = templateMap.get(key) ?? {
        incidentIds: new Set(),
        totalOccurrences: 0,
        services: new Set(),
        categories: new Set(),
        hasApprovedResolution: false,
        lastSeenAt: snap.createdAt,
      };
      entry.incidentIds.add(snap.id);
      entry.totalOccurrences += tpl.count;
      for (const s of tpl.services) {
        if (s && s !== 'unknown') entry.services.add(s);
      }
      entry.categories.add(snap.category);
      if (snap.approvedResolution) entry.hasApprovedResolution = true;
      if (snap.createdAt > entry.lastSeenAt) entry.lastSeenAt = snap.createdAt;
      templateMap.set(key, entry);
    }

    const dayKey = snap.createdAt.slice(0, 10);
    const day = dayMap.get(dayKey) ?? { total: 0, resolved: 0, critical: 0 };
    day.total += 1;
    if (snap.status === 'resolved') day.resolved += 1;
    if (snap.criticalCount > 0) day.critical += 1;
    dayMap.set(dayKey, day);
  }

  // Count active investigations that resemble a previously resolved incident
  let potentialRegressionCount = 0;
  for (const snap of snapshots) {
    if (snap.status === 'resolved') continue;
    const matches = findSimilarIncidentMatches(snap, snapshots, verifications, {
      minScore: 45,
      limit: 5,
    });
    if (matches.some((m) => m.isRegression)) {
      potentialRegressionCount += 1;
    }
  }

  const confirmedMatchCount = verifications.filter((v) => v.verdict === 'confirmed').length;

  const topRecurringErrors: RecurringErrorSummary[] = Array.from(templateMap.entries())
    .filter(([, meta]) => meta.incidentIds.size >= 2)
    .map(([template, meta]) => ({
      template,
      incidentCount: meta.incidentIds.size,
      totalOccurrences: meta.totalOccurrences,
      services: Array.from(meta.services).slice(0, 6),
      categories: Array.from(meta.categories),
      hasApprovedResolution: meta.hasApprovedResolution,
      sampleInvestigationIds: Array.from(meta.incidentIds).slice(0, 4),
      lastSeenAt: meta.lastSeenAt,
    }))
    .sort((a, b) => b.incidentCount - a.incidentCount || b.totalOccurrences - a.totalOccurrences)
    .slice(0, 12);

  const avgResolutionHours =
    resolutionDurationsHours.length > 0
      ? Number(
          (
            resolutionDurationsHours.reduce((sum, h) => sum + h, 0) /
            resolutionDurationsHours.length
          ).toFixed(1)
        )
      : null;

  return {
    totalInvestigations: snapshots.length,
    openCount,
    investigatingCount,
    resolvedCount,
    verifiedRootCauseCount,
    approvedResolutionCount,
    confirmedMatchCount,
    potentialRegressionCount,
    avgResolutionHours,
    byCategory: Array.from(categoryMap.entries())
      .map(([category, stats]) => ({ category, ...stats }))
      .sort((a, b) => b.count - a.count),
    topRecurringErrors,
    topServices: Array.from(serviceMap.entries())
      .map(([service, stats]) => ({ service, ...stats }))
      .sort((a, b) => b.incidentCount - a.incidentCount || b.totalErrors - a.totalErrors)
      .slice(0, 10),
    timelineByDay: Array.from(dayMap.entries())
      .map(([date, stats]) => ({ date, ...stats }))
      .sort((a, b) => a.date.localeCompare(b.date)),
  };
}
