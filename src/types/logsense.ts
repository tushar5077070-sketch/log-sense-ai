export type LogLevel =
  | 'INFO'
  | 'DEBUG'
  | 'WARNING'
  | 'ERROR'
  | 'CRITICAL'
  | 'FATAL'
  | 'UNKNOWN';

export interface ParsedLogEntry {
  lineNumber: number;
  timestamp: string | null;
  timestampMs: number | null;
  level: LogLevel;
  service: string;
  traceId: string | null;
  message: string;
  normalizedMessage: string;
  raw: string;
  stackTrace?: string;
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
  count: number;
  percentage: number;
  firstSeen: string | null;
  lastSeen: string | null;
  services: string[];
  sampleLines: number[];
  isRecurring: boolean;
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

export interface SupportingEvidenceItem {
  lineNumber: number;
  timestamp: string;
  level: string;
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
  executiveSummary: string;
  relatedErrors: string[];
  triggerEvent: string;
  probableRootCause: string;
  confirmedObservations: string[];
  hypotheses: string[];
  supportingEvidence: SupportingEvidenceItem[];
  alternativeCauses: string[];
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
}

export interface LogSummaryStats {
  totalEntries: number;
  totalRawLines: number;
  severityCounts: SeverityCounts;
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
}

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  citations: number[];
  mode?: 'gemini' | 'local-heuristic';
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
  investigation?: InvestigationRecord;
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

export interface WorkspaceSettings {
  theme: 'dark' | 'light';
  defaultAnalysisMode: 'auto' | 'local';
  explorerPageSize: 25 | 50 | 100 | 250;
  timestampFormat: 'utc' | 'local';
  showNormalizedTemplates: boolean;
}

export interface InvestigationRecord {
  id: string;
  fileName: string;
  fileFormat: string;
  fileSizeBytes: number;
  status: InvestigationStatus;
  createdAt: string;
  summary: LogSummaryStats;
  timeSeries: TimeSeriesBucket[];
  errorClusters: ErrorCluster[];
  anomalies: AnomalySpike[];
  correlationChains: CorrelationChain[];
  causalityGraph?: CausalityGraph;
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
}

export interface SampleLogMeta {
  id: string;
  title: string;
  fileName: string;
  category: string;
  description: string;
  lineCount: number;
}
