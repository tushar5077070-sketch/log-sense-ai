export type LogLevel =
  | 'INFO'
  | 'DEBUG'
  | 'WARNING'
  | 'ERROR'
  | 'CRITICAL'
  | 'FATAL'
  | 'UNKNOWN';

export type LogFormatType =
  | 'log'
  | 'txt'
  | 'csv'
  | 'json-lines'
  | 'json-array'
  | 'json-object'
  | 'logfmt'
  | 'syslog'
  | 'clf'
  | 'mixed';

export type SeverityCategory = 'critical' | 'error' | 'warning' | 'healthy' | 'unknown';

export interface FormatDetectionResult {
  format: LogFormatType;
  label: string;
  confidence: number;
  mixedFormats?: Array<{ format: LogFormatType; count: number }>;
}

export interface DuplicateSummary {
  totalFailureEvents: number;
  uniqueFailureTemplates: number;
  recurringPatternCount: number;
  exactDuplicateEvents: number;
  exactDuplicateGroupCount: number;
}

export interface SeverityCategoryCounts {
  critical: number;
  error: number;
  warning: number;
  healthy: number;
  unknown: number;
}

export interface ParsedLogEntry {
  lineNumber: number;
  endLineNumber?: number;
  timestamp: string | null;
  timestampMs: number | null;
  level: LogLevel;
  levelSource?: 'explicit' | 'inferred' | 'missing';
  service: string;
  serviceSource?: 'explicit' | 'inferred' | 'missing';
  traceId: string | null;
  errorCode?: string | null;
  message: string;
  normalizedMessage: string;
  raw: string;
  stackTrace?: string;
  sourceFormat?: LogFormatType;
  isMalformed?: boolean;
  parseWarning?: string;
  metadata?: Record<string, string | number | boolean>;
}

export interface SeverityCounts {
  INFO: number;
  DEBUG: number;
  WARNING: number;
  ERROR: number;
  CRITICAL: number;
  FATAL: number;
  UNKNOWN: number;
}

export interface TimeSeriesBucket {
  bucketLabel: string;
  startTime: string;
  endTime: string;
  totalCount: number;
  infoCount: number;
  warningCount: number;
  errorCount: number;
  criticalCount: number;
}

export interface ErrorCluster {
  id: string;
  template: string;
  sampleMessage: string;
  level: LogLevel;
  severityCategory?: 'critical' | 'error' | 'warning';
  count: number;
  percentage: number;
  firstSeen: string | null;
  lastSeen: string | null;
  services: string[];
  sampleLines: number[];
  isRecurring: boolean;
  isExactDuplicate?: boolean;
  exactDuplicateCount?: number;
  uniqueMessageCount?: number;
  hasStackTrace?: boolean;
  similarityGroup: string;
}

export interface AnomalySpike {
  bucketLabel: string;
  startTime: string;
  endTime: string;
  totalCount: number;
  errorCount: number;
  criticalCount: number;
  baselineAvg: number;
  zScore: number;
  isAnomaly: boolean;
  topErrorTemplate: string | null;
  errorRatePercent?: number;
  anomalyReason?: string;
}

export interface PrecedingEvent {
  lineNumber: number;
  timestamp: string | null;
  level: LogLevel;
  service: string;
  message: string;
  deltaSeconds: number | null;
}

export interface CorrelationChain {
  id: string;
  failureLine: number;
  failureTimestamp: string | null;
  failureLevel: LogLevel;
  failureService: string;
  failureMessage: string;
  precedingEvents: PrecedingEvent[];
  relatedServices: string[];
  confidenceScore: number;
  summary: string;
}

export type DiagnosisStatus = 'confirmed' | 'probable' | 'inconclusive';

export interface ChronologicalEventItem {
  lineNumber: number;
  timestamp: string;
  level: string;
  service: string;
  event: string;
  causalLink: string;
  relationshipType: 'observed' | 'hypothesis';
}

export interface PotentialImpactSummary {
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Unknown';
  summary: string;
  affectedServices: string[];
  userFacingEffects: string[];
  observedVsInferred: string;
}

export interface SupportingEvidenceItem {
  lineNumber: number;
  timestamp: string;
  level: string;
  service?: string;
  sourceFormat?: string;
  excerpt: string;
  relevance: string;
}

export interface RecommendationItem {
  title: string;
  explanation: string;
  debuggingSteps: string[];
  possibleSolutions: string[];
  preventionSteps: string[];
}

export interface RootCauseReport {
  mode: 'gemini' | 'local-heuristic';
  modelName: string;
  generatedAt: string;
  notice?: string;
  diagnosisStatus?: DiagnosisStatus;
  uncertaintyNote?: string;
  executiveSummary: string;
  relatedErrors: string[];
  triggerEvent: string;
  probableRootCause: string;
  confirmedObservations: string[];
  hypotheses: string[];
  supportingEvidence: SupportingEvidenceItem[];
  chronologicalSequence?: ChronologicalEventItem[];
  potentialImpact?: PotentialImpactSummary;
  debuggingSteps?: string[];
  alternativeCauses: string[];
  missingInformation?: string[];
  confidence: {
    level: 'High' | 'Medium' | 'Low';
    score: number;
    rationale: string;
  };
  recommendations: RecommendationItem[];
}

export interface RedactionSummary {
  redactionCount: number;
  redactionTypes: string[];
  secretCount?: number;
  piiCount?: number;
  promptInjectionSignals?: number;
}

export interface LogSummaryStats {
  totalEntries: number;
  totalRawLines: number;
  severityCounts: SeverityCounts;
  severityCategories?: SeverityCategoryCounts;
  duplicateSummary?: DuplicateSummary;
  formatDetection?: FormatDetectionResult;
  errorRatePercent: number;
  timeRange: {
    start: string | null;
    end: string | null;
    durationLabel: string;
  };
  services: Array<{ name: string; count: number; errorCount: number }>;
  firstFailure: {
    lineNumber: number;
    timestamp: string | null;
    level: LogLevel;
    message: string;
  } | null;
  malformedLineCount: number;
  truncatedLineCount?: number;
  isTruncated?: boolean;
  storedEntryCount?: number;
  compactedFromCount?: number;
  missingServiceCount?: number;
  missingTimestampCount?: number;
}

export interface EvidenceSnippet {
  lineNumber: number;
  timestamp: string;
  level: string;
  service: string;
  excerpt: string;
}

export interface RelatedInvestigationRef {
  id: string;
  fileName: string;
  createdAt: string;
  similarityNote: string;
}

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  citations: number[];
  mode?: 'gemini' | 'local-heuristic';
  answerable?: boolean;
  missingEvidence?: string;
  evidenceSnippets?: EvidenceSnippet[];
  suggestedFollowUps?: string[];
  relatedInvestigations?: RelatedInvestigationRef[];
  createdAt: string;
}

export type InvestigationStatus = 'open' | 'investigating' | 'resolved';

export type AnalysisStageId =
  | 'reading'
  | 'parsing'
  | 'patterns'
  | 'correlating'
  | 'root-cause'
  | 'recommendations';

export interface AnalysisProgressEvent {
  type: 'progress' | 'complete' | 'error';
  stage?: AnalysisStageId;
  label?: string;
  detail?: string;
  percent?: number;
  stageIndex?: number;
  totalStages?: number;
  linesProcessed?: number;
  entriesParsed?: number;
  bytesProcessed?: number;
  totalBytes?: number;
  investigation?: InvestigationRecord;
  aiFallbackUsed?: boolean;
  notice?: string;
  error?: string;
}

export type JobStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'completed_with_fallback'
  | 'failed'
  | 'cancelled';

export interface JobProgressSnapshot {
  stage: AnalysisStageId | 'queued';
  stageIndex: number;
  totalStages: number;
  label: string;
  detail: string;
  linesProcessed?: number;
  entriesParsed?: number;
  bytesProcessed?: number;
  totalBytes?: number;
  stageDurationsMs: Partial<Record<AnalysisStageId, number>>;
}

export interface AnalysisJobPublic {
  id: string;
  kind: 'analyze' | 'reanalyze';
  sourceName: string;
  status: JobStatus;
  queuePosition: number;
  createdAt: string;
  startedAt: string | null;
  completedAt: string | null;
  elapsedMs: number;
  progress: JobProgressSnapshot;
  investigationId: string | null;
  aiFallbackUsed: boolean;
  notice?: string;
  error?: string;
}

export interface CausalityNode {
  id: string;
  title: string;
  service: string;
  level: LogLevel;
  timestamp: string | null;
  lineNumbers: number[];
  occurrenceCount: number;
  kind: 'observed' | 'inferred';
  evidenceExcerpt: string;
}

export interface CausalityEdge {
  id: string;
  sourceId: string;
  targetId: string;
  relationshipType: 'observed' | 'inferred';
  label: string;
  deltaSeconds: number | null;
  rationale: string;
}

export interface CausalityGraph {
  nodes: CausalityNode[];
  edges: CausalityEdge[];
  disclaimer: string;
}

export type TimelineHighlightKind =
  | 'earliest-warning'
  | 'earliest-failure'
  | 'critical-onset'
  | 'cascade-origin'
  | 'cascade-impact'
  | 'anomaly-spike'
  | 'stack-trace'
  | 'recovery-signal'
  | 'out-of-order'
  | 'missing-timestamp';

export type TimelineEvidenceTier =
  | 'shared-trace'
  | 'shared-error-code'
  | 'same-service-sequence'
  | 'temporal-proximity';

export interface TimelineMilestoneRef {
  eventId: string;
  lineNumber: number;
  timestampUtc: string | null;
  level: LogLevel;
  service: string;
  message: string;
}

export interface TimelineRelationship {
  id: string;
  sourceEventId: string;
  targetEventId: string;
  sourceLineNumber: number;
  targetLineNumber: number;
  evidenceTier: TimelineEvidenceTier;
  isStrongEvidence: boolean;
  label: string;
  deltaMs: number | null;
  rationale: string;
}

export interface TimelineCascadeStep {
  eventId: string;
  lineNumber: number;
  timestampUtc: string | null;
  service: string;
  level: LogLevel;
  summary: string;
  deltaMsFromPrev: number | null;
  linkEvidence: TimelineEvidenceTier | 'origin';
}

export interface TimelineCascadeChain {
  id: string;
  title: string;
  evidenceStrength: 'strong' | 'moderate' | 'hypothesis';
  services: string[];
  totalSpanMs: number | null;
  steps: TimelineCascadeStep[];
  explanation: string;
}

export interface TimelineEventNode {
  id: string;
  order: number;
  timestampUtc: string | null;
  endTimestampUtc: string | null;
  timestampMs: number | null;
  endTimestampMs: number | null;
  deltaFromPrevMs: number | null;
  hasMissingTimestamp: boolean;
  isOutOfOrder: boolean;
  level: LogLevel;
  severityCategory: SeverityCategory;
  service: string;
  servicesInvolved: string[];
  title: string;
  summary: string;
  groupReason: 'single' | 'same-trace' | 'recurring-pattern' | 'healthy-burst';
  entryCount: number;
  lineNumbers: number[];
  firstLineNumber: number;
  lastLineNumber: number;
  traceIds: string[];
  errorCodes: string[];
  hasStackTrace: boolean;
  highlights: TimelineHighlightKind[];
  importanceScore: number;
  importanceReason?: string;
  originalEntries: ParsedLogEntry[];
}

export interface TimelineTimestampStats {
  totalEntries: number;
  normalizedCount: number;
  missingCount: number;
  outOfOrderCount: number;
  coveragePercent: number;
  spanStartUtc: string | null;
  spanEndUtc: string | null;
  spanDurationMs: number | null;
  spanLabel: string;
}

export interface TimelineDataQualityGap {
  id: string;
  severity: 'high' | 'warning' | 'info';
  title: string;
  detail: string;
  affectedCount: number;
  sampleLines: number[];
}

export interface ReconstructedTimeline {
  generatedAt: string;
  disclaimer: string;
  timestampStats: TimelineTimestampStats;
  earliestWarning: TimelineMilestoneRef | null;
  earliestFailure: TimelineMilestoneRef | null;
  peakCritical: TimelineMilestoneRef | null;
  events: TimelineEventNode[];
  totalEventCount: number;
  groupedFromEntryCount: number;
  relationships: TimelineRelationship[];
  cascades: TimelineCascadeChain[];
  dataQualityGaps: TimelineDataQualityGap[];
  isCompacted?: boolean;
  omittedHealthyEntryCount?: number;
}

export interface WorkspaceSettings {
  theme: 'dark' | 'light';
  defaultAnalysisMode: 'auto' | 'local';
  explorerPageSize: 25 | 50 | 100 | 250;
  timestampFormat: 'utc' | 'local';
  showNormalizedTemplates: boolean;
}

export type IncidentCategory =
  | 'Database'
  | 'Memory & Performance'
  | 'Network & Connectivity'
  | 'Authentication & Security'
  | 'Configuration'
  | 'Dependency / Timeout'
  | 'Resource Exhaustion'
  | 'Application Error'
  | 'Uncategorized';

export type MatchVerdict = 'unverified' | 'confirmed' | 'related' | 'rejected';

export interface IncidentKnowledge {
  category: IncidentCategory;
  verifiedRootCause: string | null;
  verifiedBy: string | null;
  verifiedAt: string | null;
  approvedResolution: string | null;
  resolutionApprovedBy: string | null;
  resolutionApprovedAt: string | null;
  resolvedAt: string | null;
}

export interface SimilaritySignalBreakdown {
  templateScore: number;
  errorCodeScore: number;
  serviceScore: number;
  signatureScore: number;
  compositeScore: number;
}

export interface HistoricalIncidentMatch {
  targetId: string;
  fileName: string;
  createdAt: string;
  status: InvestigationStatus;
  category: IncidentCategory;
  errorCount: number;
  criticalCount: number;
  warningCount: number;
  probableRootCause: string;
  verifiedRootCause: string | null;
  approvedResolution: string | null;
  resolvedAt: string | null;
  confidenceLabel: 'Strong match (verify)' | 'Potential match' | 'Weak resemblance';
  signals: SimilaritySignalBreakdown;
  sharedTemplates: string[];
  sharedErrorCodes: string[];
  sharedServices: string[];
  divergenceNotes: string[];
  isRegression: boolean;
  verdict: MatchVerdict;
  verificationNote: string | null;
  verifiedBy: string | null;
  verifiedAt: string | null;
}

export interface IncidentComparison {
  source: {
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
    services: string[];
    errorCodes: string[];
  };
  target: {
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
    services: string[];
    errorCodes: string[];
  };
  match: HistoricalIncidentMatch;
  sharedTemplates: string[];
  onlyInSourceTemplates: string[];
  onlyInTargetTemplates: string[];
  onlyInSourceServices: string[];
  onlyInTargetServices: string[];
  onlyInSourceCodes: string[];
  onlyInTargetCodes: string[];
  cautionNote: string;
}

export interface RecurringErrorSummary {
  template: string;
  incidentCount: number;
  totalOccurrences: number;
  services: string[];
  categories: IncidentCategory[];
  hasApprovedResolution: boolean;
  sampleInvestigationIds: string[];
  lastSeenAt: string;
}

export interface HistoricalAnalytics {
  totalInvestigations: number;
  openCount: number;
  investigatingCount: number;
  resolvedCount: number;
  verifiedRootCauseCount: number;
  approvedResolutionCount: number;
  confirmedMatchCount: number;
  potentialRegressionCount: number;
  avgResolutionHours: number | null;
  byCategory: Array<{
    category: IncidentCategory;
    count: number;
    resolvedCount: number;
    errorCount: number;
    criticalCount: number;
  }>;
  topRecurringErrors: RecurringErrorSummary[];
  topServices: Array<{
    service: string;
    incidentCount: number;
    totalErrors: number;
  }>;
  timelineByDay: Array<{
    date: string;
    total: number;
    resolved: number;
    critical: number;
  }>;
}

export type ServiceDependencySignalKind =
  | 'explicit-metadata'
  | 'explicit-message'
  | 'shared-trace'
  | 'shared-error-code'
  | 'temporal-correlation';

export type ServicePropagationRole =
  | 'likely-origin'
  | 'propagator'
  | 'impacted-downstream'
  | 'isolated-failure'
  | 'healthy';

export type ServiceHealthStatus = 'Critical' | 'Degraded' | 'Warning' | 'Healthy';

export interface ServiceDependencyEvidence {
  signalKind: ServiceDependencySignalKind;
  relationshipType: 'observed' | 'inferred';
  lineNumber: number;
  targetLineNumber?: number;
  timestampUtc: string | null;
  sourceService: string;
  targetService: string;
  traceId?: string | null;
  errorCode?: string | null;
  excerpt: string;
  rationale: string;
  deltaMs?: number | null;
}

export interface ServiceDependencyNode {
  id: string;
  name: string;
  nodeKind: 'service' | 'external';
  status: ServiceHealthStatus;
  propagationRole: ServicePropagationRole;
  totalLogs: number;
  criticalCount: number;
  errorCount: number;
  warningCount: number;
  infoCount: number;
  errorRate: number;
  firstSeenUtc: string | null;
  lastSeenUtc: string | null;
  firstErrorLine: number | null;
  firstErrorUtc: string | null;
  firstErrorMessage: string | null;
  topErrorTemplates: Array<{
    template: string;
    sampleMessage: string;
    count: number;
    level: LogLevel;
    sampleLine: number;
  }>;
  errorCodes: string[];
  traceIds: string[];
  upstreamDependencies: string[];
  downstreamDependents: string[];
  observedLinkCount: number;
  inferredLinkCount: number;
  sourceBreakdown: {
    explicit: number;
    inferred: number;
    missing: number;
  };
  incidentSummary: string;
  layer: number;
}

export interface ServiceDependencyEdge {
  id: string;
  sourceId: string;
  targetId: string;
  /** Caller service (depends on target) */
  sourceService: string;
  /** Dependency service / external host (upstream provider) */
  targetService: string;
  relationshipType: 'observed' | 'inferred';
  primarySignal: ServiceDependencySignalKind;
  signalKinds: ServiceDependencySignalKind[];
  confidenceScore: number;
  eventCount: number;
  sharedTraceCount: number;
  failureCorrelationCount: number;
  failureDirection:
    | 'target-failed-first'
    | 'source-failed-first'
    | 'both-failing'
    | 'no-failure-evidence';
  avgDeltaMs: number | null;
  label: string;
  summary: string;
  evidence: ServiceDependencyEvidence[];
}

export interface ServicePropagationStep {
  service: string;
  nodeKind: 'service' | 'external';
  status: ServiceHealthStatus;
  lineNumber: number;
  timestampUtc: string | null;
  level: LogLevel;
  message: string;
  roleInPath: 'origin' | 'intermediate' | 'downstream-impact';
  linkTypeToPrev?: 'observed' | 'inferred';
  signalKindToPrev?: ServiceDependencySignalKind;
  deltaMsFromPrev: number | null;
}

export interface ServicePropagationPath {
  id: string;
  title: string;
  classification: 'observed' | 'inferred' | 'mixed';
  traceId: string | null;
  services: string[];
  totalSpanMs: number | null;
  summary: string;
  steps: ServicePropagationStep[];
}

export interface CrossServiceCorrelationEvent {
  id: string;
  lineNumber: number;
  timestampUtc: string | null;
  level: LogLevel;
  service: string;
  relatedServices: string[];
  correlationKind: 'shared-trace' | 'explicit-reference' | 'shared-error-code' | 'temporal-window';
  relationshipType: 'observed' | 'inferred';
  traceId: string | null;
  errorCode: string | null;
  message: string;
  rationale: string;
}

export interface ServiceDependencyLimitation {
  id: string;
  severity: 'high' | 'warning' | 'info';
  title: string;
  detail: string;
  affectedCount: number;
}

export interface ServiceDependencySummary {
  observedServiceCount: number;
  externalDependencyCount: number;
  failingServiceCount: number;
  criticalServiceCount: number;
  observedEdgeCount: number;
  inferredEdgeCount: number;
  untaggedLogCount: number;
  traceCorrelationCount: number;
  likelyOriginServices: string[];
  isMultiServiceFailure: boolean;
  propagationAssessment: string;
}

export interface ServiceDependencyMap {
  generatedAt: string;
  disclaimer: string;
  summary: ServiceDependencySummary;
  nodes: ServiceDependencyNode[];
  edges: ServiceDependencyEdge[];
  propagationPaths: ServicePropagationPath[];
  correlatedEvents: CrossServiceCorrelationEvent[];
  limitations: ServiceDependencyLimitation[];
}

export interface InvestigationRecord {
  id: string;
  fileName: string;
  fileFormat: string;
  fileSizeBytes: number;
  status: InvestigationStatus;
  createdAt: string;
  category?: IncidentCategory;
  knowledge?: IncidentKnowledge;
  similarIncidents?: HistoricalIncidentMatch[];
  summary: LogSummaryStats;
  timeSeries: TimeSeriesBucket[];
  errorClusters: ErrorCluster[];
  anomalies: AnomalySpike[];
  correlationChains: CorrelationChain[];
  causalityGraph?: CausalityGraph;
  reconstructedTimeline?: ReconstructedTimeline;
  serviceDependencyMap?: ServiceDependencyMap;
  redaction: RedactionSummary;
  rootCauseReport: RootCauseReport;
  logEntries: ParsedLogEntry[];
  chatMessages: ChatMessage[];
}

export interface InvestigationListItem {
  id: string;
  fileName: string;
  fileFormat: string;
  fileSizeBytes: number;
  status: InvestigationStatus;
  createdAt: string;
  totalEntries: number;
  errorCount: number;
  criticalCount: number;
  warningCount: number;
  analysisMode: 'gemini' | 'local-heuristic';
  probableRootCause: string;
  confidenceLevel: 'High' | 'Medium' | 'Low';
  category?: IncidentCategory;
  verifiedRootCause?: string | null;
  approvedResolution?: string | null;
  resolvedAt?: string | null;
  services?: string[];
  isRegression?: boolean;
  regressionOfId?: string | null;
  regressionOfFileName?: string | null;
}

export interface SampleLogMeta {
  id: string;
  title: string;
  fileName: string;
  category: string;
  description: string;
  lineCount: number;
}

export type IntegrationProviderId =
  | 'github'
  | 'slack'
  | 'http-ingest'
  | 'jira'
  | 'cloudwatch'
  | 'kubernetes';

export type IntegrationTier = 'live' | 'planned';

export type IntegrationStatus =
  | 'not_configured'
  | 'connected'
  | 'error'
  | 'disabled';

export interface IntegrationPermissionSpec {
  key: string;
  label: string;
  description: string;
  defaultValue: boolean;
}

export interface IntegrationFieldSpec {
  key: string;
  label: string;
  type: 'text' | 'password' | 'select';
  placeholder: string;
  required: boolean;
  secret: boolean;
  helpText?: string;
  options?: Array<{ value: string; label: string }>;
}

export interface IntegrationProviderMeta {
  id: IntegrationProviderId;
  name: string;
  tier: IntegrationTier;
  category:
    | 'Source & CI'
    | 'Alerting'
    | 'Log Ingestion'
    | 'Issue Tracking'
    | 'Cloud Telemetry'
    | 'Container Platform';
  description: string;
  capabilities: string[];
  requiredEnvNote: string;
  configFields: IntegrationFieldSpec[];
  permissions: IntegrationPermissionSpec[];
}

export interface IntegrationPublicState {
  provider: IntegrationProviderMeta;
  enabled: boolean;
  status: IntegrationStatus;
  configured: boolean;
  credentialHint: string | null;
  credentialSource: 'stored' | 'env' | 'none';
  encryptionPersistence: 'persistent-env' | 'ephemeral-memory';
  config: Record<string, string>;
  permissions: Record<string, boolean>;
  lastTestedAt: string | null;
  lastSyncAt: string | null;
  lastError: string | null;
  updatedAt: string | null;
}

export interface IngestApiKeyPublic {
  id: string;
  name: string;
  keyPrefix: string;
  scopes: string[];
  lastUsedAt: string | null;
  createdAt: string;
  revokedAt: string | null;
}

export interface IntegrationsOverviewResponse {
  integrations: IntegrationPublicState[];
  ingestKeys: IngestApiKeyPublic[];
  deduplicatedEventsCount: number;
  encryptionPersistence: 'persistent-env' | 'ephemeral-memory';
}

