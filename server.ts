import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import type {
  AnalysisProgressEvent,
  AnalysisStageId,
  ChatMessage,
  IncidentCategory,
  InvestigationRecord,
  InvestigationStatus,
  MatchVerdict,
} from './src/types/logsense.ts';
import {
  answerLogQuestion,
  generateRootCauseAnalysis,
  getAiResilienceStatus,
} from './server/modules/aiAnalyzer.ts';
import {
  checkDatabaseHealth,
  clearChatMessages,
  closeDatabase,
  createIngestApiKeyRecord,
  deleteAllInvestigations,
  deleteInvestigation,
  findActiveIngestApiKeyByHash,
  findIngestedEvent,
  findSimilarInvestigations,
  getInvestigationById,
  getStoredIntegration,
  listGithubWebhookIntegrations,
  listIncidentFingerprints,
  listInvestigations,
  listMatchVerifications,
  purgeExpiredInvestigations,
  recordIngestedEvent,
  revokeIngestApiKey,
  saveChatMessage,
  saveInvestigation,
  saveMatchVerification,
  updateIngestedEventInvestigation,
  updateInvestigationKnowledge,
  updateInvestigationReport,
  updateInvestigationStatus,
  upsertStoredIntegration,
} from './server/modules/database.ts';
import {
  generateIngestApiKey,
  hashApiKey,
} from './server/modules/integrations/credentialStore.ts';
import {
  createGithubIssueFromInvestigation,
  fetchGithubFailedRuns,
  testGithubConnection,
  validateGithubRepo,
  verifyGithubWebhookSignature,
} from './server/modules/integrations/githubAdapter.ts';
import {
  disconnectIntegration,
  getEffectiveCredentials,
  listIntegrationsOverview,
  saveIntegrationConfig,
  toPublicIntegrationState,
} from './server/modules/integrations/integrationService.ts';
import {
  getDefaultPermissions,
  getProviderMeta,
} from './server/modules/integrations/registry.ts';
import {
  sendSlackIncidentAlert,
  testSlackConnection,
} from './server/modules/integrations/slackAdapter.ts';
import type { IntegrationProviderId } from './server/modules/integrations/types.ts';
import {
  buildHistoricalAnalytics,
  buildIncidentComparison,
  categorizeIncident,
  extractFingerprintSource,
  findSimilarIncidentMatches,
  INCIDENT_CATEGORIES,
} from './server/modules/incidentIntelligence.ts';
import {
  AnalysisJobQueue,
  JobQueueFullError,
  type JobReporter,
} from './server/modules/jobQueue.ts';
import { metrics } from './server/modules/metrics.ts';
import { createRateLimiter } from './server/modules/rateLimiter.ts';
import {
  csrfOriginCheck,
  getRequestOrgId,
  getRequestSessionId,
  sessionMiddleware,
} from './server/modules/session.ts';
import { analyzeLogMetrics } from './server/modules/errorDetector.ts';
import { parseLogStream } from './server/modules/logParser.ts';
import {
  buildCausalityGraph,
  buildCorrelationChains,
  clusterErrorPatterns,
  detectFrequencyAnomalies,
  summarizeDuplicates,
} from './server/modules/patternDetector.ts';
import { buildInvestigationPdfBuffer } from './server/modules/reportGenerator.ts';
import { listSampleLogs, readSampleLogContent } from './server/modules/sampleLogs.ts';
import {
  createRedactionTracker,
  redactText,
  StreamingRedactor,
  toRedactionSummary,
} from './server/modules/secretRedactor.ts';
import {
  formatTimelineAsCsv,
  formatTimelineAsJson,
  formatTimelineAsMarkdown,
  reconstructIncidentTimeline,
} from './src/lib/timelineReconstructor.ts';
import { buildServiceDependencyMap } from './src/lib/serviceDependencyEngine.ts';

dotenv.config();

const PORT = Number(process.env.PORT) || 3000;
const MAX_UPLOAD_BYTES = 15 * 1024 * 1024; // 15 MB
const STREAM_CHUNK_BYTES = 256 * 1024; // 256 KB
const ALLOWED_EXTENSIONS = new Set(['.log', '.txt', '.csv', '.json', '.jsonl', '.ndjson']);
const SUPPORTED_EXT_LIST = Array.from(ALLOWED_EXTENSIONS);
const VALID_STATUSES = new Set<InvestigationStatus>(['open', 'investigating', 'resolved']);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEFAULT_RETENTION_DAYS = Number(process.env.DATA_RETENTION_DAYS) || 30;

function isValidUuid(id: unknown): id is string {
  return typeof id === 'string' && UUID_RE.test(id);
}

function sanitizeFileName(rawName: string, fallback = 'application.log'): string {
  const base = path.basename(String(rawName || fallback));
  const cleaned = base
    .replace(/[\u0000-\u001F\u007F"\\/:*?<>|]/g, '_')
    .replace(/^\.+/, '')
    .trim()
    .slice(0, 180);
  if (!cleaned) return fallback;
  return cleaned;
}

const UPLOAD_TEMP_DIR = path.join(os.tmpdir(), 'logsense-uploads');
const UPLOAD_SWEEP_MAX_AGE_MS = 30 * 60_000;

function ensureUploadTempDir(): string {
  fs.mkdirSync(UPLOAD_TEMP_DIR, { recursive: true, mode: 0o700 });
  return UPLOAD_TEMP_DIR;
}

function sweepStaleTempUploads(maxAgeMs = UPLOAD_SWEEP_MAX_AGE_MS): number {
  let removed = 0;
  try {
    if (!fs.existsSync(UPLOAD_TEMP_DIR)) return 0;
    const cutoff = Date.now() - maxAgeMs;
    for (const entry of fs.readdirSync(UPLOAD_TEMP_DIR)) {
      const fullPath = path.join(UPLOAD_TEMP_DIR, entry);
      try {
        const st = fs.statSync(fullPath);
        if (st.isFile() && st.mtimeMs < cutoff) {
          fs.unlinkSync(fullPath);
          removed += 1;
        }
      } catch {
        // Ignore race with active unlink
      }
    }
  } catch {
    // Ignore sweep errors on restricted filesystems
  }
  return removed;
}

async function safeUnlink(filePath?: string | null): Promise<void> {
  if (!filePath) return;
  try {
    await fs.promises.unlink(filePath);
  } catch {
    // Ignore ENOENT or already-cleaned files
  }
}

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => {
      try {
        cb(null, ensureUploadTempDir());
      } catch (err) {
        cb(err instanceof Error ? err : new Error('Temp upload directory unavailable'), '');
      }
    },
    filename: (_req, _file, cb) => {
      cb(null, `${crypto.randomUUID()}.upload`);
    },
  }),
  limits: {
    fileSize: MAX_UPLOAD_BYTES,
    files: 1,
    fields: 5,
    fieldSize: 64 * 1024,
    parts: 6,
  },
});

function isGeminiConfigured(): boolean {
  const key = process.env.GEMINI_API_KEY?.trim();
  return Boolean(key && key !== 'MY_GEMINI_API_KEY');
}

const BINARY_SIGNATURES: Array<{ label: string; bytes: number[] }> = [
  { label: 'PDF document', bytes: [0x25, 0x50, 0x44, 0x46, 0x2d] },
  { label: 'ZIP / Office archive', bytes: [0x50, 0x4b, 0x03, 0x04] },
  { label: 'RAR archive', bytes: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07] },
  { label: '7-Zip archive', bytes: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c] },
  { label: 'PNG image', bytes: [0x89, 0x50, 0x4e, 0x47] },
  { label: 'JPEG image', bytes: [0xff, 0xd8, 0xff] },
  { label: 'GIF image', bytes: [0x47, 0x49, 0x46, 0x38] },
  { label: 'GZIP archive', bytes: [0x1f, 0x8b] },
  { label: 'ELF executable', bytes: [0x7f, 0x45, 0x4c, 0x46] },
  { label: 'Windows PE executable', bytes: [0x4d, 0x5a] },
  { label: 'WebAssembly binary', bytes: [0x00, 0x61, 0x73, 0x6d] },
  { label: 'SQLite database', bytes: [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66] },
  { label: 'Mach-O executable (64-bit)', bytes: [0xcf, 0xfa, 0xed, 0xfe] },
];

function validateLogBuffer(buffer: Buffer, originalName: string): Buffer {
  const ext = path.extname(originalName).toLowerCase();
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    throw new Error(
      `Unsupported file format (${ext || 'no extension'}). Please upload a .log, .txt, .csv, .json, .jsonl, or .ndjson file.`
    );
  }
  if (buffer.byteLength === 0) {
    throw new Error('The uploaded file is empty.');
  }
  if (buffer.byteLength > MAX_UPLOAD_BYTES) {
    throw new Error('File too large. Uploaded file exceeds the 15 MB size limit.');
  }

  // Reject well-known binary magic headers even if renamed to .log/.txt/.json
  for (const sig of BINARY_SIGNATURES) {
    if (
      buffer.byteLength >= sig.bytes.length &&
      sig.bytes.every((b, idx) => buffer[idx] === b)
    ) {
      throw new Error(
        `Unsupported binary file (${sig.label}). Please upload plain-text or structured JSON logs.`
      );
    }
  }

  // Scan the ENTIRE buffer for NUL bytes and excessive control bytes to defeat polyglot payloads
  let controlCount = 0;
  for (let i = 0; i < buffer.byteLength; i++) {
    const b = buffer[i];
    if (b === 0) {
      throw new Error(
        'Binary files are not supported. Please upload UTF-8 text logs (.log, .txt, .csv, .json, .jsonl, .ndjson).'
      );
    }
    if (b < 0x09 || (b > 0x0d && b < 0x20 && b !== 0x1b)) {
      controlCount++;
    }
  }
  if (controlCount / buffer.byteLength > 0.05) {
    throw new Error(
      'File contains excessive non-printable binary characters. Please upload UTF-8 text or JSON logs.'
    );
  }

  // Validate UTF-8 encoding across the entire buffer using streaming fatal decoding
  try {
    const decoder = new TextDecoder('utf-8', { fatal: true });
    for (let offset = 0; offset < buffer.byteLength; offset += STREAM_CHUNK_BYTES) {
      const end = Math.min(buffer.byteLength, offset + STREAM_CHUNK_BYTES);
      decoder.decode(buffer.subarray(offset, end), { stream: end < buffer.byteLength });
    }
    decoder.decode();
  } catch {
    throw new Error(
      'Unsupported character encoding. Please convert the log file to UTF-8 and try again.'
    );
  }

  return buffer;
}

async function validateLogFileStream(filePath: string, originalName: string): Promise<number> {
  const ext = path.extname(originalName).toLowerCase();
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    throw new Error(
      `Unsupported file format (${ext || 'no extension'}). Please upload a .log, .txt, .csv, .json, .jsonl, or .ndjson file.`
    );
  }
  const stat = await fs.promises.stat(filePath);
  if (stat.size === 0) {
    throw new Error('The uploaded file is empty.');
  }
  if (stat.size > MAX_UPLOAD_BYTES) {
    throw new Error('File too large. Uploaded file exceeds the 15 MB size limit.');
  }

  let totalBytes = 0;
  let controlCount = 0;
  let checkedHeader = false;
  const decoder = new TextDecoder('utf-8', { fatal: true });

  const stream = fs.createReadStream(filePath, { highWaterMark: STREAM_CHUNK_BYTES });
  try {
    for await (const rawChunk of stream) {
      const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
      if (!checkedHeader) {
        checkedHeader = true;
        for (const sig of BINARY_SIGNATURES) {
          if (
            chunk.byteLength >= sig.bytes.length &&
            sig.bytes.every((b, idx) => chunk[idx] === b)
          ) {
            throw new Error(
              `Unsupported binary file (${sig.label}). Please upload plain-text or structured JSON logs.`
            );
          }
        }
      }

      for (let i = 0; i < chunk.byteLength; i++) {
        const b = chunk[i];
        if (b === 0) {
          throw new Error(
            'Binary files are not supported. Please upload UTF-8 text logs (.log, .txt, .csv, .json, .jsonl, .ndjson).'
          );
        }
        if (b < 0x09 || (b > 0x0d && b < 0x20 && b !== 0x1b)) {
          controlCount++;
        }
      }

      totalBytes += chunk.byteLength;
      try {
        decoder.decode(chunk, { stream: true });
      } catch {
        throw new Error(
          'Unsupported character encoding. Please convert the log file to UTF-8 and try again.'
        );
      }
    }
    try {
      decoder.decode();
    } catch {
      throw new Error(
        'Unsupported character encoding. Please convert the log file to UTF-8 and try again.'
      );
    }
  } finally {
    stream.destroy();
  }

  if (totalBytes > 0 && controlCount / totalBytes > 0.05) {
    throw new Error(
      'File contains excessive non-printable binary characters. Please upload UTF-8 text or JSON logs.'
    );
  }
  return totalBytes;
}

async function* chunkSourceLines(
  source: { rawBuffer?: Buffer; filePath?: string },
  scrubber: StreamingRedactor,
  options?: { signal?: AbortSignal; onBytes?: (bytesRead: number) => void }
): AsyncGenerator<string> {
  const decoder = new TextDecoder('utf-8');
  let carry = '';
  let bytesRead = 0;

  const processChunk = function* (chunk: Buffer, isLast: boolean): Generator<string> {
    bytesRead += chunk.byteLength;
    options?.onBytes?.(bytesRead);
    const decoded = decoder.decode(chunk, { stream: !isLast });
    const combined = (carry + decoded).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const lines = combined.split('\n');
    carry = lines.pop() ?? '';
    if (lines.length > 0) {
      yield lines.map((line) => scrubber.redactLine(line)).join('\n') + '\n';
    }
  };

  if (source.filePath) {
    const stream = fs.createReadStream(source.filePath, { highWaterMark: STREAM_CHUNK_BYTES });
    try {
      for await (const rawChunk of stream) {
        if (options?.signal?.aborted) {
          throw new Error('Job cancelled by user.');
        }
        const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
        yield* processChunk(chunk, false);
      }
    } finally {
      stream.destroy();
    }
  } else if (source.rawBuffer) {
    const buffer = source.rawBuffer;
    for (let offset = 0; offset < buffer.byteLength; offset += STREAM_CHUNK_BYTES) {
      if (options?.signal?.aborted) {
        throw new Error('Job cancelled by user.');
      }
      const end = Math.min(buffer.byteLength, offset + STREAM_CHUNK_BYTES);
      yield* processChunk(buffer.subarray(offset, end), end >= buffer.byteLength);
    }
  }

  const tail = carry + decoder.decode();
  if (tail.length > 0) {
    yield scrubber.redactLine(tail);
  }
}

const STAGE_TOTAL = 6;
const STAGE_ORDER: AnalysisStageId[] = [
  'reading',
  'parsing',
  'patterns',
  'correlating',
  'root-cause',
  'recommendations',
];

type ProgressCallback = (
  stage: AnalysisStageId,
  label: string,
  detail: string,
  percent: number,
  counters?: {
    linesProcessed?: number;
    entriesParsed?: number;
    bytesProcessed?: number;
    totalBytes?: number;
  }
) => void;

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new Error('Job cancelled by user.');
  }
}

async function runFullAnalysisPipeline(params: {
  rawBuffer?: Buffer;
  filePath?: string;
  fileName: string;
  fileSizeBytes: number;
  ownerId: string;
  orgId?: string;
  forceLocalMode?: boolean;
  onProgress?: ProgressCallback;
  reporter?: JobReporter;
  signal?: AbortSignal;
}): Promise<{ investigation: InvestigationRecord; aiFallbackUsed: boolean; notice?: string }> {
  const pipelineStartedAt = performance.now();
  const {
    rawBuffer,
    filePath,
    fileName,
    fileSizeBytes,
    ownerId,
    forceLocalMode,
    onProgress,
    reporter,
  } = params;
  const orgId = params.orgId ?? ownerId;
  const signal = params.signal ?? reporter?.signal;

  let latestBytes = 0;
  let latestLines = 0;
  let latestEntries = 0;

  const reportStage = (stage: AnalysisStageId, label: string, detail: string) => {
    const stageIdx = Math.max(1, STAGE_ORDER.indexOf(stage) + 1);
    const counters = {
      linesProcessed: latestLines,
      entriesParsed: latestEntries,
      bytesProcessed: latestBytes,
      totalBytes: fileSizeBytes,
    };
    reporter?.stage(stage, label, detail, counters);
    onProgress?.(stage, label, detail, Math.round((stageIdx / STAGE_TOTAL) * 100), counters);
  };

  throwIfAborted(signal);
  reportStage(
    'reading',
    'Streaming & scrubbing log entries',
    `Validating ${fileName} (${(fileSizeBytes / 1024).toFixed(1)} KB) and redacting sensitive tokens`
  );
  const redactionTracker = createRedactionTracker();
  const scrubber = new StreamingRedactor(redactionTracker);

  throwIfAborted(signal);
  reportStage(
    'parsing',
    'Detecting format & extracting fields',
    `Parsing ${fileName} in ${Math.round(STREAM_CHUNK_BYTES / 1024)} KB chunks`
  );
  const parsed = await parseLogStream(
    chunkSourceLines({ rawBuffer, filePath }, scrubber, {
      signal,
      onBytes: (read) => {
        latestBytes = read;
      },
    }),
    fileName,
    {
      onChunk: ({ linesProcessed, entriesParsed }) => {
        latestLines = linesProcessed;
        latestEntries = entriesParsed;
        reporter?.counters({
          linesProcessed: latestLines,
          entriesParsed: latestEntries,
          bytesProcessed: latestBytes,
          totalBytes: fileSizeBytes,
          detail: `Processed ${linesProcessed.toLocaleString()} line(s) · ${entriesParsed.toLocaleString()} entries parsed`,
        });
        if (linesProcessed > 0 && linesProcessed % 5000 === 0) {
          onProgress?.(
            'parsing',
            'Detecting format & extracting fields',
            `Processed ${linesProcessed.toLocaleString()} line(s) from ${fileName}`,
            Math.round((2 / STAGE_TOTAL) * 100),
            {
              linesProcessed: latestLines,
              entriesParsed: latestEntries,
              bytesProcessed: latestBytes,
              totalBytes: fileSizeBytes,
            }
          );
        }
      },
    }
  );
  latestBytes = fileSizeBytes;
  latestLines = parsed.totalRawLines;
  latestEntries = parsed.entries.length;
  const redaction = toRedactionSummary(redactionTracker);

  throwIfAborted(signal);
  const errorClusters = clusterErrorPatterns(parsed.entries);
  const duplicateSummary = summarizeDuplicates(parsed.entries, errorClusters);

  const { summary, timeSeries } = analyzeLogMetrics(
    parsed.entries,
    parsed.totalRawLines,
    parsed.malformedLineCount,
    {
      formatDetection: parsed.formatDetection,
      truncatedLineCount: parsed.truncatedLineCount,
      isTruncated: parsed.isTruncated,
      duplicateSummary,
    }
  );

  reportStage(
    'patterns',
    'Detecting duplicates & anomalies',
    `Found ${duplicateSummary.exactDuplicateEvents} duplicate(s) and ${errorClusters.length} pattern(s) (${parsed.formatDetection.label})`
  );
  const anomalies = detectFrequencyAnomalies(timeSeries, parsed.entries);

  throwIfAborted(signal);
  reportStage(
    'correlating',
    'Correlating related events',
    `Tracing precursor signals across ${summary.services.length} service(s)`
  );
  const correlationChains = buildCorrelationChains(parsed.entries);
  const causalityGraph = buildCausalityGraph(
    parsed.entries,
    errorClusters,
    correlationChains
  );

  // Save a durable baseline investigation using deterministic local heuristics BEFORE calling
  // Gemini so a failed, timed-out, or cancelled AI call never corrupts or loses uploaded data.
  const baselineReport = await generateRootCauseAnalysis(
    fileName,
    parsed.entries,
    summary,
    errorClusters,
    anomalies,
    correlationChains,
    { forceLocalMode: true }
  );

  const hasFailures =
    summary.severityCounts.ERROR +
      summary.severityCounts.CRITICAL +
      summary.severityCounts.FATAL >
    0;

  const baselineCategory = categorizeIncident({
    fileName,
    rootCauseReport: baselineReport,
    errorClusters,
    summary,
    logEntries: parsed.entries,
  });

  const record: InvestigationRecord = {
    id: crypto.randomUUID(),
    fileName,
    fileFormat: parsed.detectedFormat,
    fileSizeBytes,
    status: hasFailures ? 'investigating' : 'resolved',
    createdAt: new Date().toISOString(),
    category: baselineCategory,
    knowledge: {
      category: baselineCategory,
      verifiedRootCause: null,
      verifiedBy: null,
      verifiedAt: null,
      approvedResolution: null,
      resolutionApprovedBy: null,
      resolutionApprovedAt: null,
      resolvedAt: hasFailures ? null : new Date().toISOString(),
    },
    summary,
    timeSeries,
    errorClusters,
    anomalies,
    correlationChains,
    causalityGraph,
    redaction,
    rootCauseReport: baselineReport,
    logEntries: parsed.entries,
    chatMessages: [],
  };

  saveInvestigation(record, ownerId, orgId);

  let finalReport = baselineReport;
  let aiFallbackUsed = false;
  let notice: string | undefined;

  if (!forceLocalMode && isGeminiConfigured() && !signal?.aborted) {
    reportStage(
      'root-cause',
      'Identifying probable root causes',
      'Analyzing structured evidence with Gemini AI (baseline already saved)'
    );
    const aiReport = await generateRootCauseAnalysis(
      fileName,
      parsed.entries,
      summary,
      errorClusters,
      anomalies,
      correlationChains,
      { forceLocalMode: false, fallbackToLocalOnError: true, signal }
    );
    if (aiReport.mode === 'gemini') {
      finalReport = aiReport;
      record.rootCauseReport = finalReport;
      const upgradedCategory = categorizeIncident({
        fileName,
        rootCauseReport: finalReport,
        errorClusters,
        summary,
        logEntries: parsed.entries,
      });
      record.category = upgradedCategory;
      if (record.knowledge) {
        record.knowledge.category = upgradedCategory;
      }
      updateInvestigationReport(record, ownerId, orgId);
    } else {
      aiFallbackUsed = true;
      notice =
        aiReport.notice ??
        'AI analysis was unavailable. Baseline investigation was preserved using the local rule engine.';
      finalReport = aiReport;
      record.rootCauseReport = finalReport;
      updateInvestigationReport(record, ownerId, orgId);
    }
  } else {
    reportStage(
      'root-cause',
      'Identifying probable root causes',
      forceLocalMode
        ? 'Completed using deterministic local rule engine'
        : 'GEMINI_API_KEY not configured; saved with local rule engine'
    );
  }

  reportStage(
    'recommendations',
    'Generating recommendations',
    aiFallbackUsed
      ? 'Saved with local rule engine fallback — no log data lost'
      : 'Finalizing remediation guidance and historical matches'
  );

  const candidates = listIncidentFingerprints(ownerId, orgId);
  const verifications = listMatchVerifications(ownerId, orgId);
  const similarIncidents = findSimilarIncidentMatches(
    extractFingerprintSource(record),
    candidates,
    verifications,
    { minScore: 25, limit: 8 }
  );

  metrics.recordAnalysisDuration(performance.now() - pipelineStartedAt);

  return {
    investigation: {
      ...record,
      similarIncidents,
      reconstructedTimeline: reconstructIncidentTimeline(record.logEntries, record.anomalies),
      serviceDependencyMap: buildServiceDependencyMap(record.logEntries),
    },
    aiFallbackUsed,
    ...(notice ? { notice } : {}),
  };
}

function formatApiError(err: unknown): { status: number; message: string } {
  const msg = err instanceof Error ? err.message : 'Unexpected server error';
  if (/file too large|entity too large/i.test(msg)) {
    return { status: 413, message: 'Uploaded payload exceeds the 15 MB size limit.' };
  }
  if (/unexpected field|too many (parts|files|fields)/i.test(msg)) {
    return { status: 400, message: 'Invalid multipart upload request.' };
  }
  if (/PERMISSION_DENIED|403/i.test(msg)) {
    return {
      status: 403,
      message:
        'Gemini API rejected the request (403). Please verify your GEMINI_API_KEY in Settings > Secrets.',
    };
  }
  if (/API_KEY_INVALID|401/i.test(msg)) {
    return {
      status: 401,
      message:
        'Gemini API key is invalid. Please check your GEMINI_API_KEY in Settings > Secrets.',
    };
  }
  if (/RESOURCE_EXHAUSTED|429/i.test(msg)) {
    return {
      status: 429,
      message:
        'Gemini API rate limit reached (429). Retry shortly or run Local Rule-Based Analysis Mode.',
    };
  }
  if (
    /empty|unsupported|binary|no parseable|whitespace|csv file contains|invalid json|utf-8|non-printable|character encoding/i.test(
      msg
    )
  ) {
    return { status: 400, message: msg };
  }
  // Never expose internal SQLite errors, stack traces, or filesystem paths to clients
  console.error('[LogSense API Error]', redactText(msg));
  return {
    status: 500,
    message: 'An unexpected server error occurred. Please try again.',
  };
}

function wantsNdjsonStream(req: Request): boolean {
  return (
    req.query.stream === 'true' ||
    req.headers.accept?.includes('application/x-ndjson') === true
  );
}

function wantsAsyncJob(req: Request): boolean {
  return req.query.async === 'true';
}

async function handleStreamableAnalysis(
  req: Request,
  res: Response,
  run: (onProgress?: ProgressCallback) => Promise<{
    investigation: InvestigationRecord;
    aiFallbackUsed: boolean;
    notice?: string;
  }>
) {
  if (!wantsNdjsonStream(req)) {
    const result = await run();
    res.status(201).json({
      investigation: result.investigation,
      ...(result.aiFallbackUsed ? { aiFallbackUsed: true, notice: result.notice } : {}),
    });
    return;
  }

  res.status(200);
  res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');

  const sendEvent = (evt: AnalysisProgressEvent) => {
    res.write(`${JSON.stringify(evt)}\n`);
  };

  try {
    const result = await run((stage, label, detail, percent, counters) => {
      const stageIndex = Math.max(1, STAGE_ORDER.indexOf(stage) + 1);
      sendEvent({
        type: 'progress',
        stage,
        label,
        detail,
        percent,
        stageIndex,
        totalStages: STAGE_TOTAL,
        ...counters,
      });
    });
    sendEvent({
      type: 'complete',
      percent: 100,
      stageIndex: STAGE_TOTAL,
      totalStages: STAGE_TOTAL,
      investigation: result.investigation,
      aiFallbackUsed: result.aiFallbackUsed,
      ...(result.notice ? { notice: result.notice } : {}),
    });
    res.end();
  } catch (err) {
    const formatted = formatApiError(err);
    sendEvent({ type: 'error', error: formatted.message });
    res.end();
  }
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');

  // Security headers (intentionally omits X-Frame-Options to permit preview iframe embedding)
  app.use((_req: Request, res: Response, next: NextFunction) => {
    const start = performance.now();
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('X-DNS-Prefetch-Control', 'off');
    res.setHeader(
      'Permissions-Policy',
      'camera=(), microphone=(), geolocation=(), payment=()'
    );
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.on('finish', () => {
      const durationMs = performance.now() - start;
      metrics.recordHttp(res.statusCode, durationMs);
    });
    const originalWriteHead = res.writeHead.bind(res);
    res.writeHead = ((...args: Parameters<Response['writeHead']>) => {
      if (!res.headersSent) {
        res.setHeader('X-Response-Time', `${(performance.now() - start).toFixed(1)}ms`);
      }
      return originalWriteHead(...args);
    }) as Response['writeHead'];
    next();
  });

  // Sweep abandoned temp uploads on boot and every 30 minutes
  ensureUploadTempDir();
  sweepStaleTempUploads();
  const tempSweepTimer = setInterval(() => {
    sweepStaleTempUploads();
  }, 30 * 60_000);
  if (typeof tempSweepTimer.unref === 'function') {
    tempSweepTimer.unref();
  }

  const jobQueue = new AnalysisJobQueue();

  // Enforce retention policy on boot and once every 12 hours
  if (DEFAULT_RETENTION_DAYS > 0) {
    try {
      const purged = purgeExpiredInvestigations(DEFAULT_RETENTION_DAYS);
      if (purged > 0) {
        console.log(`[LogSense Retention] Purged ${purged} expired investigation(s).`);
      }
    } catch (err) {
      console.error('[LogSense Retention Error]', err instanceof Error ? err.message : 'error');
    }
    const retentionTimer = setInterval(() => {
      try {
        purgeExpiredInvestigations(DEFAULT_RETENTION_DAYS);
      } catch {
        // Ignore transient cleanup failure
      }
    }, 12 * 60 * 60 * 1000);
    if (typeof retentionTimer.unref === 'function') {
      retentionTimer.unref();
    }
  }

  // Tiered API rate limiters
  const readLimiter = createRateLimiter({
    name: 'read',
    windowMs: 60_000,
    maxRequests: 120,
  });
  const mutationLimiter = createRateLimiter({
    name: 'mutation',
    windowMs: 60_000,
    maxRequests: 40,
  });
  const analysisLimiter = createRateLimiter({
    name: 'analysis',
    windowMs: 60_000,
    maxRequests: 12,
  });
  const chatLimiter = createRateLimiter({
    name: 'chat',
    windowMs: 60_000,
    maxRequests: 20,
  });
  const exportLimiter = createRateLimiter({
    name: 'export',
    windowMs: 60_000,
    maxRequests: 20,
  });

  // Dedicated rate limiters for external machine-to-machine ingestion & webhooks
  const ingestLimiter = createRateLimiter({
    name: 'ingest',
    windowMs: 60_000,
    maxRequests: 30,
  });
  const webhookLimiter = createRateLimiter({
    name: 'webhook',
    windowMs: 60_000,
    maxRequests: 30,
  });

  // Machine-to-machine GitHub webhook (HMAC-SHA256 verified on raw body; no browser cookie/CSRF)
  app.post(
    '/api/webhooks/github',
    webhookLimiter,
    express.raw({ type: 'application/json', limit: '5mb' }),
    async (req: Request, res: Response) => {
      try {
        const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
        if (rawBody.byteLength === 0) {
          res.status(400).json({ error: 'Empty webhook payload.' });
          return;
        }
        const sigHeader = req.get('x-hub-signature-256');
        const eventType = req.get('x-github-event') || 'unknown';

        if (!sigHeader) {
          res.status(401).json({ error: 'Missing X-Hub-Signature-256 header.' });
          return;
        }

        let payload: Record<string, unknown>;
        try {
          payload = JSON.parse(rawBody.toString('utf8')) as Record<string, unknown>;
        } catch {
          res.status(400).json({ error: 'Malformed JSON webhook body.' });
          return;
        }

        const repoFullName = String(
          (payload.repository as { full_name?: string } | undefined)?.full_name ?? ''
        )
          .trim()
          .toLowerCase();

        const candidates = listGithubWebhookIntegrations();
        let matched: {
          ownerId: string;
          orgId: string;
          repo: string;
          acceptWebhook: boolean;
        } | null = null;

        for (const row of candidates) {
          let perms: Record<string, boolean> = {};
          let cfg: Record<string, string> = {};
          try {
            perms = JSON.parse(row.permissions_json) as Record<string, boolean>;
            cfg = JSON.parse(row.config_json) as Record<string, string>;
          } catch {
            continue;
          }
          if (!perms.notifyOnCritical) continue;
          const { credentials } = getEffectiveCredentials(row, 'github');
          const secret = credentials.webhookSecret?.trim();
          if (!secret) continue;
          const cfgRepo = (cfg.repo ?? '').trim().toLowerCase();
          if (repoFullName && cfgRepo && cfgRepo !== repoFullName) continue;
          if (verifyGithubWebhookSignature({ rawBody, signatureHeader: sigHeader, secret })) {
            matched = {
              ownerId: row.owner_id,
              orgId: row.org_id,
              repo: cfg.repo || repoFullName || 'github-repo',
              acceptWebhook: true,
            };
            break;
          }
        }

        if (!matched) {
          res.status(401).json({ error: 'Invalid webhook signature or no matching workspace.' });
          return;
        }

        if (eventType === 'ping') {
          res.json({ ok: true, event: 'ping', message: 'Webhook signature verified.' });
          return;
        }

        if (eventType !== 'workflow_run') {
          res.json({ ok: true, ignored: true, event: eventType });
          return;
        }

        const action = String(payload.action ?? '');
        const run = (payload.workflow_run ?? {}) as Record<string, unknown>;
        const conclusion = String(run.conclusion ?? '');
        if (
          action !== 'completed' ||
          (conclusion !== 'failure' && conclusion !== 'timed_out' && conclusion !== 'cancelled')
        ) {
          res.json({ ok: true, ignored: true, action, conclusion });
          return;
        }

        const runId = String(run.id ?? Date.now());
        const workflowName = String(run.name ?? 'github-actions');
        const ts = String(run.updated_at ?? run.created_at ?? new Date().toISOString());
        const branch = String(run.head_branch ?? 'unknown');
        const sha = String(run.head_sha ?? '').slice(0, 7) || 'unknown';
        const title = redactText(String(run.display_title ?? workflowName)).slice(0, 200);
        const runUrl = String(run.html_url ?? '');
        const logText = `${ts} ERROR [${workflowName}] Webhook workflow_run #${runId} conclusion=${conclusion} branch=${branch} sha=${sha} title="${title}" url=${runUrl}`;
        const contentHash = crypto
          .createHash('sha256')
          .update(`github-webhook::${matched.repo}::${runId}::${logText}`, 'utf8')
          .digest('hex');

        const sourceName = sanitizeFileName(
          `gh_webhook_${matched.repo.replace('/', '_')}_run_${runId}.log`
        );
        const existingEvent = findIngestedEvent(
          matched.ownerId,
          matched.orgId,
          'github',
          contentHash
        );
        if (existingEvent) {
          res.status(200).json({
            ok: true,
            deduplicated: true,
            investigationId: existingEvent.investigationId,
          });
          return;
        }

        recordIngestedEvent({
          ownerId: matched.ownerId,
          orgId: matched.orgId,
          providerId: 'github',
          externalId: `${matched.repo}#${runId}`,
          contentHash,
          sourceName,
        });

        const buf = Buffer.from(logText, 'utf8');
        const job = jobQueue.enqueue({
          ownerId: matched.ownerId,
          orgId: matched.orgId,
          kind: 'analyze',
          sourceName,
          totalBytes: buf.byteLength,
          runner: async (reporter) => {
            const result = await runFullAnalysisPipeline({
              rawBuffer: buf,
              fileName: sourceName,
              fileSizeBytes: buf.byteLength,
              ownerId: matched.ownerId,
              orgId: matched.orgId,
              forceLocalMode: true,
              reporter,
            });
            updateIngestedEventInvestigation({
              ownerId: matched.ownerId,
              orgId: matched.orgId,
              providerId: 'github',
              contentHash,
              investigationId: result.investigation.id,
            });
            return {
              investigationId: result.investigation.id,
              aiFallbackUsed: result.aiFallbackUsed,
              notice: result.notice,
            };
          },
        });

        res.status(202).json({ ok: true, queued: true, jobId: job.id, deduplicated: false });
      } catch (err) {
        if (err instanceof JobQueueFullError) {
          res.setHeader('Retry-After', '5');
          res.status(503).json({ error: err.message });
          return;
        }
        const formatted = formatApiError(err);
        res.status(formatted.status).json({ error: formatted.message });
      }
    }
  );

  // Machine-to-machine HTTP Log Ingestion API (Bearer ls_live_... key auth; no browser cookie/CSRF)
  app.post(
    '/api/ingest/logs',
    ingestLimiter,
    express.text({ type: ['text/plain', 'application/x-ndjson'], limit: '15mb' }),
    express.json({ limit: '15mb' }),
    async (req: Request, res: Response) => {
      try {
        const authHeader = req.get('authorization') || '';
        const match = /^Bearer\s+(ls_live_[A-Za-z0-9_-]{16,128})$/.exec(authHeader.trim());
        if (!match) {
          res.status(401).json({
            error: 'Missing or invalid Bearer API key. Generate a key in Settings > Integrations.',
          });
          return;
        }
        const keyRecord = findActiveIngestApiKeyByHash(hashApiKey(match[1]));
        if (!keyRecord || !keyRecord.scopes.includes('logs:ingest')) {
          res.status(401).json({ error: 'API key is invalid, revoked, or lacks logs:ingest scope.' });
          return;
        }

        let logText = '';
        let rawFileName = 'ingested_logs.log';
        let forceLocalMode = false;

        if (typeof req.body === 'string') {
          logText = req.body;
          const headerName = req.get('x-logsense-source');
          if (headerName) rawFileName = headerName;
        } else if (req.body && typeof req.body === 'object') {
          const bodyObj = req.body as Record<string, unknown>;
          if (typeof bodyObj.source === 'string' && bodyObj.source.trim()) {
            rawFileName = bodyObj.source.trim();
          } else if (typeof bodyObj.fileName === 'string' && bodyObj.fileName.trim()) {
            rawFileName = bodyObj.fileName.trim();
          } else if (typeof bodyObj.service === 'string' && bodyObj.service.trim()) {
            rawFileName = `${bodyObj.service.trim()}.log`;
          }
          if (bodyObj.mode === 'local') forceLocalMode = true;

          if (typeof bodyObj.content === 'string') {
            logText = bodyObj.content;
          } else if (typeof bodyObj.logs === 'string') {
            logText = bodyObj.logs;
          } else if (Array.isArray(bodyObj.logs)) {
            logText = bodyObj.logs
              .map((entry) => (typeof entry === 'string' ? entry : JSON.stringify(entry)))
              .join('\n');
            if (!path.extname(rawFileName)) rawFileName = `${rawFileName}.jsonl`;
          } else if (Array.isArray(req.body)) {
            logText = (req.body as unknown[])
              .map((entry) => (typeof entry === 'string' ? entry : JSON.stringify(entry)))
              .join('\n');
            rawFileName = 'ingested_logs.jsonl';
          } else {
            logText = JSON.stringify(bodyObj);
            if (!path.extname(rawFileName)) rawFileName = `${rawFileName}.json`;
          }
        }

        if (!logText.trim()) {
          res.status(400).json({ error: 'Request body contains no log content to ingest.' });
          return;
        }

        let safeName = sanitizeFileName(rawFileName, 'ingested_logs.log');
        const ext = path.extname(safeName).toLowerCase();
        if (!ALLOWED_EXTENSIONS.has(ext)) safeName = `${safeName}.log`;

        const buf = Buffer.from(logText, 'utf8');
        validateLogBuffer(buf, safeName);

        const row = getStoredIntegration(keyRecord.ownerId, keyRecord.orgId, 'http-ingest');
        const defaultPerms = getDefaultPermissions(getProviderMeta('http-ingest')!);
        let perms = defaultPerms;
        if (row?.permissions_json) {
          try {
            perms = { ...defaultPerms, ...(JSON.parse(row.permissions_json) as Record<string, boolean>) };
          } catch {
            // keep defaults
          }
        }

        const contentHash = crypto
          .createHash('sha256')
          .update(buf)
          .digest('hex');

        if (perms.deduplicateByHash !== false) {
          const existingEvent = findIngestedEvent(
            keyRecord.ownerId,
            keyRecord.orgId,
            'http-ingest',
            contentHash
          );
          if (existingEvent) {
            res.status(200).json({
              ok: true,
              deduplicated: true,
              investigationId: existingEvent.investigationId,
              message: 'Identical payload already ingested; skipped duplicate investigation.',
            });
            return;
          }
        }

        recordIngestedEvent({
          ownerId: keyRecord.ownerId,
          orgId: keyRecord.orgId,
          providerId: 'http-ingest',
          externalId: req.get('x-logsense-event-id') || null,
          contentHash,
          sourceName: safeName,
        });

        const useAsync =
          req.query.async === 'true' ||
          (req.query.async !== 'false' && perms.allowAsyncAnalysis !== false);

        if (useAsync) {
          const job = jobQueue.enqueue({
            ownerId: keyRecord.ownerId,
            orgId: keyRecord.orgId,
            kind: 'analyze',
            sourceName: safeName,
            totalBytes: buf.byteLength,
            runner: async (reporter) => {
              const result = await runFullAnalysisPipeline({
                rawBuffer: buf,
                fileName: safeName,
                fileSizeBytes: buf.byteLength,
                ownerId: keyRecord.ownerId,
                orgId: keyRecord.orgId,
                forceLocalMode,
                reporter,
              });
              updateIngestedEventInvestigation({
                ownerId: keyRecord.ownerId,
                orgId: keyRecord.orgId,
                providerId: 'http-ingest',
                contentHash,
                investigationId: result.investigation.id,
              });
              return {
                investigationId: result.investigation.id,
                aiFallbackUsed: result.aiFallbackUsed,
                notice: result.notice,
              };
            },
          });
          res.status(202).json({
            ok: true,
            queued: true,
            deduplicated: false,
            jobId: job.id,
            contentHash: contentHash.slice(0, 16),
          });
          return;
        }

        const result = await runFullAnalysisPipeline({
          rawBuffer: buf,
          fileName: safeName,
          fileSizeBytes: buf.byteLength,
          ownerId: keyRecord.ownerId,
          orgId: keyRecord.orgId,
          forceLocalMode,
        });
        updateIngestedEventInvestigation({
          ownerId: keyRecord.ownerId,
          orgId: keyRecord.orgId,
          providerId: 'http-ingest',
          contentHash,
          investigationId: result.investigation.id,
        });
        res.status(201).json({
          ok: true,
          deduplicated: false,
          investigationId: result.investigation.id,
          contentHash: contentHash.slice(0, 16),
          aiFallbackUsed: result.aiFallbackUsed,
        });
      } catch (err) {
        if (err instanceof JobQueueFullError) {
          res.setHeader('Retry-After', '5');
          res.status(503).json({ error: err.message });
          return;
        }
        const formatted = formatApiError(err);
        res.status(formatted.status).json({ error: formatted.message });
      }
    }
  );

  // Higher JSON cap strictly for /api/analyze/paste; compact 1 MB cap for all other routes
  app.use('/api/analyze/paste', express.json({ limit: '15mb' }));
  app.use(express.json({ limit: '1mb' }));
  app.use('/api', sessionMiddleware, csrfOriginCheck, (req: Request, res: Response, next: NextFunction) => {
    if (req.method === 'GET' || req.method === 'HEAD') {
      readLimiter(req, res, next);
      return;
    }
    next();
  });

  app.get('/api/health/live', (_req: Request, res: Response) => {
    res.json({
      ok: true,
      uptimeSeconds: metrics.snapshot().uptimeSeconds,
    });
  });

  app.get('/api/health/ready', (_req: Request, res: Response) => {
    const db = checkDatabaseHealth();
    const jobs = jobQueue.stats();
    const ready = db.ok && jobs.accepting;
    res.status(ready ? 200 : 503).json({
      ok: ready,
      database: db,
      jobs,
    });
  });

  app.get('/api/health', (_req: Request, res: Response) => {
    const db = checkDatabaseHealth();
    const jobs = jobQueue.stats();
    const ai = getAiResilienceStatus();
    const snap = metrics.snapshot({
      jobs,
      aiCircuit: ai.circuitBreaker,
      aiConcurrency: ai.concurrency,
      db,
    });
    const status =
      !db.ok || !jobs.accepting || ai.circuitBreaker.state === 'open' ? 'degraded' : 'ok';
    res.status(db.ok ? 200 : 503).json({
      ok: db.ok,
      status,
      geminiConfigured: isGeminiConfigured(),
      maxUploadMb: 15,
      retentionDays: DEFAULT_RETENTION_DAYS,
      supportedExtensions: SUPPORTED_EXT_LIST,
      uptimeSeconds: snap.uptimeSeconds,
      memoryMb: snap.memoryMb,
      database: db,
      jobs,
      ai,
    });
  });

  app.get('/api/metrics', (_req: Request, res: Response) => {
    const db = checkDatabaseHealth();
    const ai = getAiResilienceStatus();
    res.json(
      metrics.snapshot({
        jobs: jobQueue.stats(),
        aiCircuit: ai.circuitBreaker,
        aiConcurrency: ai.concurrency,
        db,
      })
    );
  });

  app.param('jobId', (_req: Request, res: Response, next: NextFunction, val: string) => {
    if (!isValidUuid(val)) {
      res.status(400).json({ error: 'Invalid job identifier.' });
      return;
    }
    next();
  });

  app.get('/api/jobs', (req: Request, res: Response) => {
    const ownerId = getRequestSessionId(req);
    const orgId = getRequestOrgId(req);
    res.json({ jobs: jobQueue.listJobs(ownerId, orgId) });
  });

  app.get('/api/jobs/:jobId', (req: Request, res: Response) => {
    const ownerId = getRequestSessionId(req);
    const orgId = getRequestOrgId(req);
    const job = jobQueue.getJob(String(req.params.jobId), ownerId, orgId);
    if (!job) {
      res.status(404).json({ error: 'Analysis job not found.' });
      return;
    }
    const shouldInclude =
      req.query.includeInvestigation !== 'false' &&
      job.investigationId &&
      (job.status === 'completed' || job.status === 'completed_with_fallback');
    if (shouldInclude && job.investigationId) {
      const record = getInvestigationById(job.investigationId, ownerId, orgId);
      if (record) {
        if (!record.causalityGraph) {
          record.causalityGraph = buildCausalityGraph(
            record.logEntries,
            record.errorClusters,
            record.correlationChains
          );
        }
        res.json({ job, investigation: attachLiveIntelligence(record, ownerId, orgId) });
        return;
      }
    }
    res.json({ job });
  });

  app.delete('/api/jobs/:jobId', mutationLimiter, (req: Request, res: Response) => {
    const ownerId = getRequestSessionId(req);
    const orgId = getRequestOrgId(req);
    const job = jobQueue.cancelJob(String(req.params.jobId), ownerId, orgId);
    if (!job) {
      res.status(404).json({ error: 'Analysis job not found.' });
      return;
    }
    res.json({ ok: true, job });
  });

  app.get('/api/samples', (_req: Request, res: Response) => {
    res.json({ samples: listSampleLogs() });
  });

  app.post(
    '/api/analyze/upload',
    analysisLimiter,
    upload.single('file'),
    async (req: Request, res: Response) => {
      const tempPath = req.file?.path;
      let transferredToJob = false;
      try {
        if (!req.file || !tempPath) {
          res.status(400).json({ error: 'No log file was provided.' });
          return;
        }
        const safeName = sanitizeFileName(req.file.originalname);
        await validateLogFileStream(tempPath, safeName);
        const forceLocalMode = req.body?.mode === 'local';
        const fileSizeBytes = req.file.size;
        const ownerId = getRequestSessionId(req);
        const orgId = getRequestOrgId(req);

        if (wantsAsyncJob(req)) {
          const job = jobQueue.enqueue({
            ownerId,
            orgId,
            kind: 'analyze',
            sourceName: safeName,
            totalBytes: fileSizeBytes,
            runner: async (reporter) => {
              const result = await runFullAnalysisPipeline({
                filePath: tempPath,
                fileName: safeName,
                fileSizeBytes,
                ownerId,
                orgId,
                forceLocalMode,
                reporter,
              });
              return {
                investigationId: result.investigation.id,
                aiFallbackUsed: result.aiFallbackUsed,
                notice: result.notice,
              };
            },
            cleanup: () => safeUnlink(tempPath),
          });
          transferredToJob = true;
          res.status(202).json({ jobId: job.id, job });
          return;
        }

        await handleStreamableAnalysis(req, res, (onProgress) =>
          runFullAnalysisPipeline({
            filePath: tempPath,
            fileName: safeName,
            fileSizeBytes,
            ownerId,
            orgId,
            forceLocalMode,
            onProgress,
          })
        );
      } catch (err) {
        if (err instanceof JobQueueFullError) {
          res.setHeader('Retry-After', '5');
          res.status(503).json({ error: err.message });
          return;
        }
        const formatted = formatApiError(err);
        res.status(formatted.status).json({ error: formatted.message });
      } finally {
        if (!transferredToJob) {
          await safeUnlink(tempPath);
        }
      }
    }
  );

  app.post('/api/analyze/paste', analysisLimiter, async (req: Request, res: Response) => {
    try {
      const content = typeof req.body?.content === 'string' ? req.body.content : '';
      const rawName =
        typeof req.body?.fileName === 'string' && req.body.fileName.trim()
          ? sanitizeFileName(req.body.fileName.trim(), 'pasted_application.log')
          : 'pasted_application.log';
      const forceLocalMode = req.body?.mode === 'local';

      if (!content.trim()) {
        res.status(400).json({ error: 'Please paste log content before analyzing.' });
        return;
      }

      const buf = Buffer.from(content, 'utf8');
      if (buf.byteLength > MAX_UPLOAD_BYTES) {
        res.status(413).json({ error: 'Pasted log content exceeds 15 MB limit.' });
        return;
      }

      const ext = path.extname(rawName).toLowerCase();
      const safeName = ALLOWED_EXTENSIONS.has(ext) ? rawName : `${rawName}.log`;
      validateLogBuffer(buf, safeName);
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);

      if (wantsAsyncJob(req)) {
        const job = jobQueue.enqueue({
          ownerId,
          orgId,
          kind: 'analyze',
          sourceName: safeName,
          totalBytes: buf.byteLength,
          runner: async (reporter) => {
            const result = await runFullAnalysisPipeline({
              rawBuffer: buf,
              fileName: safeName,
              fileSizeBytes: buf.byteLength,
              ownerId,
              orgId,
              forceLocalMode,
              reporter,
            });
            return {
              investigationId: result.investigation.id,
              aiFallbackUsed: result.aiFallbackUsed,
              notice: result.notice,
            };
          },
        });
        res.status(202).json({ jobId: job.id, job });
        return;
      }

      await handleStreamableAnalysis(req, res, (onProgress) =>
        runFullAnalysisPipeline({
          rawBuffer: buf,
          fileName: safeName,
          fileSizeBytes: buf.byteLength,
          ownerId,
          orgId,
          forceLocalMode,
          onProgress,
        })
      );
    } catch (err) {
      if (err instanceof JobQueueFullError) {
        res.setHeader('Retry-After', '5');
        res.status(503).json({ error: err.message });
        return;
      }
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.post('/api/analyze/sample/:sampleId', analysisLimiter, async (req: Request, res: Response) => {
    try {
      const sample = readSampleLogContent(String(req.params.sampleId));
      if (!sample) {
        res.status(404).json({ error: 'Sample log scenario not found.' });
        return;
      }
      const forceLocalMode = req.body?.mode === 'local';
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const buf = Buffer.from(sample.content, 'utf8');

      if (wantsAsyncJob(req)) {
        const job = jobQueue.enqueue({
          ownerId,
          orgId,
          kind: 'analyze',
          sourceName: sample.meta.fileName,
          totalBytes: sample.sizeBytes,
          runner: async (reporter) => {
            const result = await runFullAnalysisPipeline({
              rawBuffer: buf,
              fileName: sample.meta.fileName,
              fileSizeBytes: sample.sizeBytes,
              ownerId,
              orgId,
              forceLocalMode,
              reporter,
            });
            return {
              investigationId: result.investigation.id,
              aiFallbackUsed: result.aiFallbackUsed,
              notice: result.notice,
            };
          },
        });
        res.status(202).json({ jobId: job.id, job });
        return;
      }

      await handleStreamableAnalysis(req, res, (onProgress) =>
        runFullAnalysisPipeline({
          rawBuffer: buf,
          fileName: sample.meta.fileName,
          fileSizeBytes: sample.sizeBytes,
          ownerId,
          orgId,
          forceLocalMode,
          onProgress,
        })
      );
    } catch (err) {
      if (err instanceof JobQueueFullError) {
        res.setHeader('Retry-After', '5');
        res.status(503).json({ error: err.message });
        return;
      }
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  const VALID_CATEGORIES = new Set<string>(INCIDENT_CATEGORIES);
  const VALID_VERDICTS = new Set<string>(['unverified', 'confirmed', 'related', 'rejected']);

  const attachLiveIntelligence = (
    record: InvestigationRecord,
    ownerId: string,
    orgId: string
  ): InvestigationRecord => {
    const candidates = listIncidentFingerprints(ownerId, orgId);
    const verifications = listMatchVerifications(ownerId, orgId);
    const similarIncidents = findSimilarIncidentMatches(
      extractFingerprintSource(record),
      candidates,
      verifications,
      { minScore: 25, limit: 8 }
    );
    return {
      ...record,
      similarIncidents,
      reconstructedTimeline:
        record.reconstructedTimeline ??
        reconstructIncidentTimeline(record.logEntries, record.anomalies),
      serviceDependencyMap:
        record.serviceDependencyMap ?? buildServiceDependencyMap(record.logEntries),
    };
  };

  app.get('/api/investigations', (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const items = listInvestigations(ownerId, orgId);
      const fingerprints = listIncidentFingerprints(ownerId, orgId);
      const verifications = listMatchVerifications(ownerId, orgId);
      const fpById = new Map(fingerprints.map((f) => [f.id, f]));

      // Compute potential regression indicator (active incident matching a previously resolved one)
      const enriched = items.map((item) => {
        const fp = fpById.get(item.id);
        let isRegression = false;
        let regressionOfId: string | null = null;
        let regressionOfFileName: string | null = null;
        if (fp && item.status !== 'resolved') {
          const matches = findSimilarIncidentMatches(fp, fingerprints, verifications, {
            minScore: 45,
            limit: 4,
          });
          const reg = matches.find((m) => m.isRegression);
          if (reg) {
            isRegression = true;
            regressionOfId = reg.targetId;
            regressionOfFileName = reg.fileName;
          }
        }
        return {
          ...item,
          isRegression,
          regressionOfId,
          regressionOfFileName,
        };
      });

      const q = String(req.query.q ?? '').trim().toLowerCase();
      const categoryFilter = String(req.query.category ?? '').trim();
      const statusFilter = String(req.query.status ?? '').trim();
      const serviceFilter = String(req.query.service ?? '').trim().toLowerCase();
      const verifiedOnly = req.query.hasVerifiedRootCause === 'true';
      const approvedOnly = req.query.hasApprovedResolution === 'true';
      const regressionOnly = req.query.regressionOnly === 'true';

      const filtered = enriched.filter((item) => {
        if (statusFilter === 'active' && item.status === 'resolved') return false;
        if (statusFilter && statusFilter !== 'all' && statusFilter !== 'active' && item.status !== statusFilter) {
          return false;
        }
        if (categoryFilter && categoryFilter !== 'ALL' && item.category !== categoryFilter) {
          return false;
        }
        if (
          serviceFilter &&
          serviceFilter !== 'all' &&
          !(item.services ?? []).some((s) => s.toLowerCase().includes(serviceFilter))
        ) {
          return false;
        }
        if (verifiedOnly && !item.verifiedRootCause) return false;
        if (approvedOnly && !item.approvedResolution) return false;
        if (regressionOnly && !item.isRegression) return false;
        if (q) {
          const hay = [
            item.fileName,
            item.probableRootCause,
            item.verifiedRootCause ?? '',
            item.approvedResolution ?? '',
            item.category ?? '',
            item.status,
            ...(item.services ?? []),
          ]
            .join(' ')
            .toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      res.json({ investigations: filtered });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.get('/api/intelligence/analytics', (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const snapshots = listIncidentFingerprints(ownerId, orgId);
      const verifications = listMatchVerifications(ownerId, orgId);
      const analytics = buildHistoricalAnalytics(snapshots, verifications);
      res.json({ analytics });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.delete('/api/investigations', mutationLimiter, (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const deletedCount = deleteAllInvestigations(ownerId, orgId);
      res.json({ ok: true, deletedCount });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  // Reject malformed UUID path params across all /api/investigations/:id routes early
  app.param('id', (_req: Request, res: Response, next: NextFunction, val: string) => {
    if (!isValidUuid(val)) {
      res.status(400).json({ error: 'Invalid investigation identifier.' });
      return;
    }
    next();
  });
  app.param('otherId', (_req: Request, res: Response, next: NextFunction, val: string) => {
    if (!isValidUuid(val)) {
      res.status(400).json({ error: 'Invalid comparison investigation identifier.' });
      return;
    }
    next();
  });
  app.param('targetId', (_req: Request, res: Response, next: NextFunction, val: string) => {
    if (!isValidUuid(val)) {
      res.status(400).json({ error: 'Invalid target investigation identifier.' });
      return;
    }
    next();
  });

  app.get('/api/investigations/:id', (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const record = getInvestigationById(String(req.params.id), ownerId, orgId);
      if (!record) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }
      if (!record.causalityGraph) {
        record.causalityGraph = buildCausalityGraph(
          record.logEntries,
          record.errorClusters,
          record.correlationChains
        );
      }
      res.json({ investigation: attachLiveIntelligence(record, ownerId, orgId) });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.patch('/api/investigations/:id/knowledge', mutationLimiter, (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const body = (req.body ?? {}) as Record<string, unknown>;

      const patch: {
        category?: IncidentCategory;
        verifiedRootCause?: string | null;
        verifiedBy?: string | null;
        approvedResolution?: string | null;
        resolutionApprovedBy?: string | null;
      } = {};

      if (body.category !== undefined) {
        const cat = String(body.category);
        if (!VALID_CATEGORIES.has(cat)) {
          res.status(400).json({ error: 'Invalid incident category.' });
          return;
        }
        patch.category = cat as IncidentCategory;
      }
      if (body.verifiedRootCause !== undefined) {
        patch.verifiedRootCause =
          body.verifiedRootCause === null ? null : String(body.verifiedRootCause);
      }
      if (body.verifiedBy !== undefined) {
        patch.verifiedBy = body.verifiedBy === null ? null : String(body.verifiedBy);
      }
      if (body.approvedResolution !== undefined) {
        patch.approvedResolution =
          body.approvedResolution === null ? null : String(body.approvedResolution);
      }
      if (body.resolutionApprovedBy !== undefined) {
        patch.resolutionApprovedBy =
          body.resolutionApprovedBy === null ? null : String(body.resolutionApprovedBy);
      }

      const updated = updateInvestigationKnowledge(
        String(req.params.id),
        ownerId,
        patch,
        orgId
      );
      if (!updated) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }
      res.json({ investigation: attachLiveIntelligence(updated, ownerId, orgId) });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.get('/api/investigations/:id/similar', (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const record = getInvestigationById(String(req.params.id), ownerId, orgId);
      if (!record) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }
      const candidates = listIncidentFingerprints(ownerId, orgId);
      const verifications = listMatchVerifications(ownerId, orgId);
      const matches = findSimilarIncidentMatches(
        extractFingerprintSource(record),
        candidates,
        verifications,
        { minScore: 20, limit: 12 }
      );
      res.json({ matches });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.get('/api/investigations/:id/compare/:otherId', (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const sourceRec = getInvestigationById(String(req.params.id), ownerId, orgId);
      const targetRec = getInvestigationById(String(req.params.otherId), ownerId, orgId);
      if (!sourceRec || !targetRec) {
        res.status(404).json({ error: 'One or both investigations were not found.' });
        return;
      }
      const verifications = listMatchVerifications(ownerId, orgId);
      const comparison = buildIncidentComparison(
        extractFingerprintSource(sourceRec),
        extractFingerprintSource(targetRec),
        verifications
      );
      res.json({ comparison });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.post('/api/investigations/:id/matches/:targetId/verify', mutationLimiter, (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const verdict = String(req.body?.verdict ?? '');
      if (!VALID_VERDICTS.has(verdict)) {
        res.status(400).json({
          error: 'Invalid verdict. Expected unverified, confirmed, related, or rejected.',
        });
        return;
      }
      const saved = saveMatchVerification({
        ownerId,
        orgId,
        sourceInvestigationId: String(req.params.id),
        targetInvestigationId: String(req.params.targetId),
        verdict: verdict as MatchVerdict,
        note: req.body?.note !== undefined ? String(req.body.note) : null,
        verifiedBy: req.body?.verifiedBy !== undefined ? String(req.body.verifiedBy) : null,
      });
      if (!saved) {
        res.status(404).json({ error: 'One or both investigations were not found.' });
        return;
      }
      const record = getInvestigationById(String(req.params.id), ownerId, orgId);
      res.json({
        verification: saved,
        similarIncidents: record
          ? attachLiveIntelligence(record, ownerId, orgId).similarIncidents ?? []
          : [],
      });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.patch('/api/investigations/:id/status', mutationLimiter, (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const status = req.body?.status as InvestigationStatus;
      if (!VALID_STATUSES.has(status)) {
        res.status(400).json({ error: 'Invalid status. Expected open, investigating, or resolved.' });
        return;
      }
      const updated = updateInvestigationStatus(
        String(req.params.id),
        ownerId,
        status,
        orgId
      );
      if (!updated) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }
      res.json({ investigation: attachLiveIntelligence(updated, ownerId, orgId) });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.post('/api/investigations/:id/reanalyze', analysisLimiter, async (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const record = getInvestigationById(String(req.params.id), ownerId, orgId);
      if (!record) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }
      const forceLocalMode = req.body?.mode === 'local';

      if (wantsAsyncJob(req)) {
        const job = jobQueue.enqueue({
          ownerId,
          orgId,
          kind: 'reanalyze',
          sourceName: record.fileName,
          totalBytes: record.fileSizeBytes,
          runner: async (reporter) => {
            reporter.stage(
              'root-cause',
              'Re-analyzing root causes',
              forceLocalMode || !isGeminiConfigured()
                ? 'Running deterministic local rule engine'
                : 'Synthesizing evidence with Gemini AI'
            );
            const updatedReport = await generateRootCauseAnalysis(
              record.fileName,
              record.logEntries,
              record.summary,
              record.errorClusters,
              record.anomalies,
              record.correlationChains,
              { forceLocalMode, fallbackToLocalOnError: true, signal: reporter.signal }
            );
            const updated: InvestigationRecord = {
              ...record,
              rootCauseReport: updatedReport,
            };
            updateInvestigationReport(updated, ownerId, orgId);
            const aiFallbackUsed =
              !forceLocalMode && isGeminiConfigured() && updatedReport.mode !== 'gemini';
            return {
              investigationId: record.id,
              aiFallbackUsed,
              notice: aiFallbackUsed ? updatedReport.notice : undefined,
            };
          },
        });
        res.status(202).json({ jobId: job.id, job });
        return;
      }

      const updatedReport = await generateRootCauseAnalysis(
        record.fileName,
        record.logEntries,
        record.summary,
        record.errorClusters,
        record.anomalies,
        record.correlationChains,
        { forceLocalMode, fallbackToLocalOnError: true }
      );

      const updated: InvestigationRecord = {
        ...record,
        rootCauseReport: updatedReport,
      };
      updateInvestigationReport(updated, ownerId, orgId);
      const aiFallbackUsed =
        !forceLocalMode && isGeminiConfigured() && updatedReport.mode !== 'gemini';
      res.json({
        investigation: attachLiveIntelligence(updated, ownerId, orgId),
        ...(aiFallbackUsed ? { aiFallbackUsed: true, notice: updatedReport.notice } : {}),
      });
    } catch (err) {
      if (err instanceof JobQueueFullError) {
        res.setHeader('Retry-After', '5');
        res.status(503).json({ error: err.message });
        return;
      }
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.delete('/api/investigations/:id', mutationLimiter, (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const deleted = deleteInvestigation(String(req.params.id), ownerId, orgId);
      if (!deleted) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }
      res.json({ ok: true });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.post('/api/investigations/:id/chat', chatLimiter, async (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const record = getInvestigationById(String(req.params.id), ownerId, orgId);
      if (!record) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }

      const rawQuestion = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
      if (!rawQuestion) {
        res.status(400).json({ error: 'Question cannot be empty.' });
        return;
      }
      if (rawQuestion.length > 2000) {
        res.status(400).json({ error: 'Question exceeds 2000 character limit.' });
        return;
      }
      // Redact any accidentally pasted secrets or PII before storing or forwarding to Gemini
      const question = redactText(rawQuestion);
      const forceLocalMode = req.body?.mode === 'local';

      const relatedInvestigations = findSimilarInvestigations(
        ownerId,
        record.id,
        record.rootCauseReport.probableRootCause,
        record.errorClusters.map((c) => c.template),
        orgId
      );

      const userMsg: ChatMessage = {
        id: crypto.randomUUID(),
        role: 'user',
        content: question,
        citations: [],
        createdAt: new Date().toISOString(),
      };

      const reply = await answerLogQuestion({
        question,
        fileName: record.fileName,
        entries: record.logEntries,
        summary: record.summary,
        clusters: record.errorClusters,
        anomalies: record.anomalies,
        chains: record.correlationChains,
        report: record.rootCauseReport,
        history: record.chatMessages,
        relatedInvestigations,
        forceLocalMode,
      });

      const assistantMsg: ChatMessage = {
        id: crypto.randomUUID(),
        role: 'assistant',
        content: reply.answer,
        citations: reply.citations,
        mode: reply.mode,
        answerable: reply.answerable,
        missingEvidence: reply.missingEvidence,
        evidenceSnippets: reply.evidenceSnippets,
        suggestedFollowUps: reply.suggestedFollowUps,
        relatedInvestigations: reply.relatedInvestigations,
        createdAt: new Date().toISOString(),
      };

      saveChatMessage(record.id, ownerId, userMsg, orgId);
      saveChatMessage(record.id, ownerId, assistantMsg, orgId);

      res.json({
        messages: [...record.chatMessages, userMsg, assistantMsg],
        latest: assistantMsg,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.delete('/api/investigations/:id/chat', mutationLimiter, (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const cleared = clearChatMessages(String(req.params.id), ownerId, orgId);
      if (!cleared) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }
      res.json({ ok: true, messages: [] });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.get('/api/investigations/:id/timeline', exportLimiter, (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const record = getInvestigationById(String(req.params.id), ownerId, orgId);
      if (!record) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }
      const timeline =
        record.reconstructedTimeline ??
        reconstructIncidentTimeline(record.logEntries, record.anomalies);
      const rawFormat = String(req.query.format ?? 'json').toLowerCase();
      const safeDownloadName = sanitizeFileName(record.fileName).replace(/[^A-Za-z0-9_.-]/g, '_');

      res.setHeader('X-Content-Type-Options', 'nosniff');
      if (rawFormat === 'csv') {
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader(
          'Content-Disposition',
          `attachment; filename="LogSense_Timeline_${safeDownloadName}.csv"`
        );
        res.send(formatTimelineAsCsv(timeline, record.fileName));
        return;
      }

      if (rawFormat === 'md' || rawFormat === 'markdown') {
        res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
        res.setHeader(
          'Content-Disposition',
          `attachment; filename="LogSense_Timeline_${safeDownloadName}.md"`
        );
        res.send(formatTimelineAsMarkdown(timeline, record.fileName));
        return;
      }

      if (rawFormat !== 'json') {
        res.status(400).json({ error: 'Unsupported export format. Use json, csv, or md.' });
        return;
      }

      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="LogSense_Timeline_${safeDownloadName}.json"`
      );
      res.send(formatTimelineAsJson(timeline, record.fileName));
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.get('/api/investigations/:id/dependencies', (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const record = getInvestigationById(String(req.params.id), ownerId, orgId);
      if (!record) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }
      const serviceDependencyMap =
        record.serviceDependencyMap ?? buildServiceDependencyMap(record.logEntries);
      res.json({ serviceDependencyMap });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.get('/api/investigations/:id/report.pdf', exportLimiter, async (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const record = getInvestigationById(String(req.params.id), ownerId, orgId);
      if (!record) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }
      if (!record.reconstructedTimeline) {
        record.reconstructedTimeline = reconstructIncidentTimeline(
          record.logEntries,
          record.anomalies
        );
      }
      const pdfBuffer = await buildInvestigationPdfBuffer(record);
      const safeDownloadName = sanitizeFileName(record.fileName).replace(/[^A-Za-z0-9_.-]/g, '_');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="LogSense_Report_${safeDownloadName}.pdf"`
      );
      res.send(pdfBuffer);
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  // -------------------------------------------------------------------------
  // Infrastructure Integrations API (session-protected & org-isolated)
  // -------------------------------------------------------------------------

  app.param('providerId', (_req: Request, res: Response, next: NextFunction, val: string) => {
    if (!getProviderMeta(val)) {
      res.status(400).json({ error: 'Unknown integration provider.' });
      return;
    }
    next();
  });

  app.param('keyId', (_req: Request, res: Response, next: NextFunction, val: string) => {
    if (!isValidUuid(val)) {
      res.status(400).json({ error: 'Invalid API key identifier.' });
      return;
    }
    next();
  });

  app.get('/api/integrations', (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      res.json(listIntegrationsOverview(ownerId, orgId));
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.put('/api/integrations/:providerId', mutationLimiter, (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const providerId = String(req.params.providerId) as IntegrationProviderId;
      const body = (req.body ?? {}) as Record<string, unknown>;
      const updated = saveIntegrationConfig({
        ownerId,
        orgId,
        providerId,
        enabled: typeof body.enabled === 'boolean' ? body.enabled : undefined,
        config:
          body.config && typeof body.config === 'object' && !Array.isArray(body.config)
            ? (body.config as Record<string, unknown>)
            : undefined,
        secrets:
          body.secrets && typeof body.secrets === 'object' && !Array.isArray(body.secrets)
            ? (body.secrets as Record<string, unknown>)
            : undefined,
        permissions:
          body.permissions && typeof body.permissions === 'object' && !Array.isArray(body.permissions)
            ? (body.permissions as Record<string, unknown>)
            : undefined,
      });
      res.json({ integration: updated });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Could not save integration configuration.';
      res.status(400).json({ error: msg });
    }
  });

  app.post(
    '/api/integrations/:providerId/test',
    mutationLimiter,
    async (req: Request, res: Response) => {
      try {
        const ownerId = getRequestSessionId(req);
        const orgId = getRequestOrgId(req);
        const providerId = String(req.params.providerId) as IntegrationProviderId;
        const meta = getProviderMeta(providerId);
        if (!meta || meta.tier === 'planned') {
          res.status(400).json({ error: 'This integration adapter is not yet available for live testing.' });
          return;
        }

        const existing = getStoredIntegration(ownerId, orgId, providerId);
        const cfg = existing?.config_json
          ? (JSON.parse(existing.config_json) as Record<string, string>)
          : {};
        const perms = existing?.permissions_json
          ? (JSON.parse(existing.permissions_json) as Record<string, boolean>)
          : getDefaultPermissions(meta);
        const { credentials } = getEffectiveCredentials(existing, providerId);
        const now = new Date().toISOString();

        if (providerId === 'http-ingest') {
          const state = toPublicIntegrationState(ownerId, orgId, providerId, existing);
          res.json({
            ok: state.configured,
            message: state.configured
              ? 'HTTP Log Ingestion API is active with scoped Bearer API key(s).'
              : 'Create at least one API key before sending logs to /api/ingest/logs.',
            integration: state,
          });
          return;
        }

        let result: { ok: boolean; message: string; details?: Record<string, string | number> };
        if (providerId === 'github') {
          const repo = cfg.repo?.trim() || '';
          const token = credentials.token?.trim() || '';
          if (!repo) {
            result = { ok: false, message: 'Save a target repository (owner/repo) before testing.' };
          } else {
            validateGithubRepo(repo);
            result = await testGithubConnection({ token, repo });
          }
        } else if (providerId === 'slack') {
          const authMode = cfg.authMode === 'bot' ? 'bot' : 'webhook';
          const sendTestMessage = Boolean((req.body as Record<string, unknown> | undefined)?.sendTestMessage);
          result = await testSlackConnection(
            {
              authMode,
              webhookUrl: credentials.webhookUrl,
              botToken: credentials.botToken,
              channelId: cfg.channelId,
            },
            { sendTestMessage }
          );
        } else {
          result = { ok: false, message: 'Unsupported integration provider.' };
        }

        const enabled = existing ? Boolean(existing.enabled) : true;
        const saved = upsertStoredIntegration({
          ownerId,
          orgId,
          providerId,
          enabled,
          status: !enabled ? 'disabled' : result.ok ? 'connected' : 'error',
          config: cfg,
          credentialsEnc: existing?.credentials_enc ?? null,
          credentialHint: existing?.credential_hint ?? null,
          permissions: perms,
          lastTestedAt: now,
          lastError: result.ok ? null : result.message,
        });

        res.status(result.ok ? 200 : 400).json({
          ok: result.ok,
          message: result.message,
          details: result.details,
          integration: toPublicIntegrationState(ownerId, orgId, providerId, saved),
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Integration connectivity test failed.';
        res.status(400).json({ error: redactText(msg).slice(0, 300) });
      }
    }
  );

  app.delete('/api/integrations/:providerId', mutationLimiter, (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const providerId = String(req.params.providerId) as IntegrationProviderId;
      disconnectIntegration(ownerId, orgId, providerId);
      res.json({
        ok: true,
        integration: toPublicIntegrationState(ownerId, orgId, providerId, null),
      });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.post('/api/integrations/github/sync', analysisLimiter, async (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const orgId = getRequestOrgId(req);
      const existing = getStoredIntegration(ownerId, orgId, 'github');
      const cfg = existing?.config_json
        ? (JSON.parse(existing.config_json) as Record<string, string>)
        : {};
      const perms = existing?.permissions_json
        ? (JSON.parse(existing.permissions_json) as Record<string, boolean>)
        : getDefaultPermissions(getProviderMeta('github')!);
      const { credentials } = getEffectiveCredentials(existing, 'github');

      if (existing && !existing.enabled) {
        res.status(400).json({ error: 'GitHub integration is currently disabled.' });
        return;
      }
      if (!perms.syncWorkflowLogs) {
        res.status(403).json({
          error: 'Permission "Sync failed workflow runs" is turned off for GitHub.',
        });
        return;
      }
      const repo = cfg.repo?.trim() || '';
      const token = credentials.token?.trim() || '';
      if (!repo || !token) {
        res.status(400).json({ error: 'Configure GitHub repository and token first.' });
        return;
      }

      const limit = Math.min(10, Math.max(1, Number((req.body as Record<string, unknown> | undefined)?.limit) || 5));
      const runs = await fetchGithubFailedRuns({ token, repo, limit });
      let syncedCount = 0;
      let skippedDuplicates = 0;
      const investigationIds: string[] = [];

      for (const run of runs) {
        const dup = findIngestedEvent(ownerId, orgId, 'github', run.contentHash);
        if (dup) {
          skippedDuplicates += 1;
          continue;
        }
        recordIngestedEvent({
          ownerId,
          orgId,
          providerId: 'github',
          externalId: run.externalId,
          contentHash: run.contentHash,
          sourceName: run.sourceName,
        });
        const buf = Buffer.from(run.logText, 'utf8');
        const result = await runFullAnalysisPipeline({
          rawBuffer: buf,
          fileName: run.sourceName,
          fileSizeBytes: buf.byteLength,
          ownerId,
          orgId,
          forceLocalMode: true,
        });
        updateIngestedEventInvestigation({
          ownerId,
          orgId,
          providerId: 'github',
          contentHash: run.contentHash,
          investigationId: result.investigation.id,
        });
        investigationIds.push(result.investigation.id);
        syncedCount += 1;
      }

      const now = new Date().toISOString();
      const saved = upsertStoredIntegration({
        ownerId,
        orgId,
        providerId: 'github',
        enabled: true,
        status: 'connected',
        config: cfg,
        credentialsEnc: existing?.credentials_enc ?? null,
        credentialHint: existing?.credential_hint ?? null,
        permissions: perms,
        lastTestedAt: existing?.last_tested_at ?? now,
        lastSyncAt: now,
        lastError: null,
      });

      res.json({
        ok: true,
        fetchedCount: runs.length,
        syncedCount,
        skippedDuplicates,
        investigationIds,
        integration: toPublicIntegrationState(ownerId, orgId, 'github', saved),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'GitHub workflow sync failed.';
      res.status(400).json({ error: redactText(msg).slice(0, 300) });
    }
  });

  app.post(
    '/api/integrations/github/issues/:id',
    mutationLimiter,
    async (req: Request, res: Response) => {
      try {
        const ownerId = getRequestSessionId(req);
        const orgId = getRequestOrgId(req);
        const record = getInvestigationById(String(req.params.id), ownerId, orgId);
        if (!record) {
          res.status(404).json({ error: 'Investigation not found.' });
          return;
        }
        const existing = getStoredIntegration(ownerId, orgId, 'github');
        if (!existing || !existing.enabled || existing.status !== 'connected') {
          res.status(400).json({
            error: 'GitHub is not connected. Verify your connection in Settings > Integrations.',
          });
          return;
        }
        const cfg = JSON.parse(existing.config_json) as Record<string, string>;
        const perms = JSON.parse(existing.permissions_json) as Record<string, boolean>;
        if (!perms.createIssues) {
          res.status(403).json({
            error: 'Permission "Create GitHub issues" is disabled in Settings > Integrations.',
          });
          return;
        }
        const { credentials } = getEffectiveCredentials(existing, 'github');
        if (!credentials.token || !cfg.repo) {
          res.status(400).json({ error: 'Missing GitHub token or repository configuration.' });
          return;
        }
        const issue = await createGithubIssueFromInvestigation({
          token: credentials.token,
          repo: cfg.repo,
          investigation: record,
        });
        res.status(201).json({ ok: true, ...issue });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Failed to create GitHub issue.';
        res.status(400).json({ error: redactText(msg).slice(0, 300) });
      }
    }
  );

  app.post(
    '/api/integrations/slack/notify/:id',
    mutationLimiter,
    async (req: Request, res: Response) => {
      try {
        const ownerId = getRequestSessionId(req);
        const orgId = getRequestOrgId(req);
        const record = getInvestigationById(String(req.params.id), ownerId, orgId);
        if (!record) {
          res.status(404).json({ error: 'Investigation not found.' });
          return;
        }
        const existing = getStoredIntegration(ownerId, orgId, 'slack');
        if (!existing || !existing.enabled || existing.status !== 'connected') {
          res.status(400).json({
            error: 'Slack is not connected. Verify your connection in Settings > Integrations.',
          });
          return;
        }
        const cfg = JSON.parse(existing.config_json) as Record<string, string>;
        const perms = JSON.parse(existing.permissions_json) as Record<string, boolean>;
        if (!perms.sendIncidentAlerts) {
          res.status(403).json({
            error: 'Permission "Send incident notifications" is disabled in Settings > Integrations.',
          });
          return;
        }
        const { credentials } = getEffectiveCredentials(existing, 'slack');
        const result = await sendSlackIncidentAlert({
          creds: {
            authMode: cfg.authMode === 'bot' ? 'bot' : 'webhook',
            webhookUrl: credentials.webhookUrl,
            botToken: credentials.botToken,
            channelId: cfg.channelId,
          },
          investigation: record,
          includeRootCauseSummary: perms.includeRootCauseSummary !== false,
          appUrl: process.env.APP_URL?.trim() || undefined,
        });
        res.status(result.ok ? 200 : 400).json(result);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Failed to send Slack notification.';
        res.status(400).json({ error: redactText(msg).slice(0, 300) });
      }
    }
  );

  app.post(
    '/api/integrations/http-ingest/keys',
    mutationLimiter,
    (req: Request, res: Response) => {
      try {
        const ownerId = getRequestSessionId(req);
        const orgId = getRequestOrgId(req);
        const rawName = String((req.body as Record<string, unknown> | undefined)?.name ?? '').trim();
        if (!rawName) {
          res.status(400).json({ error: 'Provide a descriptive name for the ingestion API key.' });
          return;
        }
        const { rawKey, keyPrefix, keyHash } = generateIngestApiKey();
        const keyMeta = createIngestApiKeyRecord({
          id: crypto.randomUUID(),
          ownerId,
          orgId,
          name: rawName,
          keyPrefix,
          keyHash,
          scopes: ['logs:ingest'],
        });
        res.status(201).json({
          apiKey: rawKey,
          keyMeta,
          notice: 'Copy this key now. For security, it is stored as a SHA-256 hash and cannot be viewed again.',
        });
      } catch (err) {
        const formatted = formatApiError(err);
        res.status(formatted.status).json({ error: formatted.message });
      }
    }
  );

  app.delete(
    '/api/integrations/http-ingest/keys/:keyId',
    mutationLimiter,
    (req: Request, res: Response) => {
      try {
        const ownerId = getRequestSessionId(req);
        const orgId = getRequestOrgId(req);
        const revoked = revokeIngestApiKey(String(req.params.keyId), ownerId, orgId);
        if (!revoked) {
          res.status(404).json({ error: 'API key not found or already revoked.' });
          return;
        }
        res.json({ ok: true });
      } catch (err) {
        const formatted = formatApiError(err);
        res.status(formatted.status).json({ error: formatted.message });
      }
    }
  );

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const formatted = formatApiError(err);
    res.status(formatted.status).json({ error: formatted.message });
  });

  const httpServer = http.createServer(app);
  httpServer.keepAliveTimeout = 65_000;
  httpServer.headersTimeout = 66_000;
  httpServer.requestTimeout = 120_000;

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ws: { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  try {
    const dataDir = path.resolve(process.cwd(), 'data');
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true });
    }
  } catch {
    // database.ts will fall back to /tmp/logsense-data if cwd is read-only
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`LogSense AI server running on http://0.0.0.0:${PORT}`);
  });

  let shuttingDown = false;
  const gracefulShutdown = (signalName: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[LogSense] Received ${signalName}, draining active jobs and closing...`);
    clearInterval(tempSweepTimer);
    httpServer.close(() => {
      // Connections closed
    });
    void (async () => {
      try {
        await jobQueue.drain(10_000);
        jobQueue.dispose();
        metrics.stop();
        closeDatabase();
      } finally {
        process.exit(0);
      }
    })();
    const forceExit = setTimeout(() => process.exit(1), 15_000);
    if (typeof forceExit.unref === 'function') forceExit.unref();
  };

  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
  process.on('SIGINT', () => gracefulShutdown('SIGINT'));
}

startServer();
