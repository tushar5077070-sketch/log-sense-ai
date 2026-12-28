import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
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
import { answerLogQuestion, generateRootCauseAnalysis } from './server/modules/aiAnalyzer.ts';
import {
  clearChatMessages,
  deleteAllInvestigations,
  deleteInvestigation,
  findSimilarInvestigations,
  getInvestigationById,
  listIncidentFingerprints,
  listInvestigations,
  listMatchVerifications,
  purgeExpiredInvestigations,
  saveChatMessage,
  saveInvestigation,
  saveMatchVerification,
  updateInvestigationKnowledge,
  updateInvestigationReport,
  updateInvestigationStatus,
} from './server/modules/database.ts';
import {
  buildHistoricalAnalytics,
  buildIncidentComparison,
  categorizeIncident,
  extractFingerprintSource,
  findSimilarIncidentMatches,
  INCIDENT_CATEGORIES,
} from './server/modules/incidentIntelligence.ts';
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

const upload = multer({
  storage: multer.memoryStorage(),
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

async function* chunkBufferLines(
  buffer: Buffer,
  scrubber: StreamingRedactor
): AsyncGenerator<string> {
  const decoder = new TextDecoder('utf-8');
  let carry = '';
  for (let offset = 0; offset < buffer.byteLength; offset += STREAM_CHUNK_BYTES) {
    const end = Math.min(buffer.byteLength, offset + STREAM_CHUNK_BYTES);
    const decoded = decoder.decode(buffer.subarray(offset, end), { stream: end < buffer.byteLength });
    const combined = (carry + decoded).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const lines = combined.split('\n');
    carry = lines.pop() ?? '';
    if (lines.length > 0) {
      yield lines.map((line) => scrubber.redactLine(line)).join('\n') + '\n';
    }
  }
  const tail = carry + decoder.decode();
  if (tail.length > 0) {
    yield scrubber.redactLine(tail);
  }
}

type ProgressCallback = (
  stage: AnalysisStageId,
  label: string,
  detail: string,
  percent: number
) => void;

async function runFullAnalysisPipeline(params: {
  rawBuffer: Buffer;
  fileName: string;
  fileSizeBytes: number;
  ownerId: string;
  forceLocalMode?: boolean;
  onProgress?: ProgressCallback;
}): Promise<InvestigationRecord> {
  const { rawBuffer, fileName, fileSizeBytes, ownerId, forceLocalMode, onProgress } = params;

  onProgress?.(
    'reading',
    'Streaming & scrubbing log entries',
    `Validating ${fileName} (${(fileSizeBytes / 1024).toFixed(1)} KB) and redacting sensitive tokens`,
    14
  );
  const redactionTracker = createRedactionTracker();
  const scrubber = new StreamingRedactor(redactionTracker);

  onProgress?.(
    'parsing',
    'Detecting format & extracting fields',
    `Parsing ${fileName} in ${Math.round(STREAM_CHUNK_BYTES / 1024)} KB chunks`,
    28
  );
  const parsed = await parseLogStream(
    chunkBufferLines(rawBuffer, scrubber),
    fileName,
    {
      onChunk: ({ linesProcessed }) => {
        if (linesProcessed > 0 && linesProcessed % 10000 === 0) {
          onProgress?.(
            'parsing',
            'Detecting format & extracting fields',
            `Processed ${linesProcessed.toLocaleString()} line(s) from ${fileName}`,
            34
          );
        }
      },
    }
  );
  const redaction = toRedactionSummary(redactionTracker);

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

  onProgress?.(
    'patterns',
    'Detecting duplicates & anomalies',
    `Found ${duplicateSummary.exactDuplicateEvents} duplicate(s) and ${errorClusters.length} pattern(s) (${parsed.formatDetection.label})`,
    48
  );
  const anomalies = detectFrequencyAnomalies(timeSeries, parsed.entries);

  onProgress?.(
    'correlating',
    'Correlating related events',
    `Tracing precursor signals across ${summary.services.length} service(s)`,
    62
  );
  const correlationChains = buildCorrelationChains(parsed.entries);
  const causalityGraph = buildCausalityGraph(
    parsed.entries,
    errorClusters,
    correlationChains
  );

  onProgress?.(
    'root-cause',
    'Identifying probable root causes',
    forceLocalMode || !isGeminiConfigured()
      ? 'Running deterministic local rule engine'
      : 'Analyzing structured evidence with Gemini AI',
    78
  );
  const rootCauseReport = await generateRootCauseAnalysis(
    fileName,
    parsed.entries,
    summary,
    errorClusters,
    anomalies,
    correlationChains,
    { forceLocalMode }
  );

  onProgress?.(
    'recommendations',
    'Generating recommendations',
    'Finalizing remediation guidance and saving investigation',
    94
  );

  const hasFailures =
    summary.severityCounts.ERROR +
      summary.severityCounts.CRITICAL +
      summary.severityCounts.FATAL >
    0;

  const category = categorizeIncident({
    fileName,
    rootCauseReport,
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
    category,
    knowledge: {
      category,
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
    rootCauseReport,
    logEntries: parsed.entries,
    chatMessages: [],
  };

  const orgId = ownerId;
  saveInvestigation(record, ownerId, orgId);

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
    reconstructedTimeline: reconstructIncidentTimeline(record.logEntries, record.anomalies),
    serviceDependencyMap: buildServiceDependencyMap(record.logEntries),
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

async function handleStreamableAnalysis(
  req: Request,
  res: Response,
  run: (onProgress?: ProgressCallback) => Promise<InvestigationRecord>
) {
  if (!wantsNdjsonStream(req)) {
    const record = await run();
    res.status(201).json({ investigation: record });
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
    const record = await run((stage, label, detail, percent) => {
      sendEvent({ type: 'progress', stage, label, detail, percent });
    });
    sendEvent({ type: 'complete', percent: 100, investigation: record });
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
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('X-DNS-Prefetch-Control', 'off');
    res.setHeader(
      'Permissions-Policy',
      'camera=(), microphone=(), geolocation=(), payment=()'
    );
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    next();
  });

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

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      ok: true,
      geminiConfigured: isGeminiConfigured(),
      maxUploadMb: 15,
      retentionDays: DEFAULT_RETENTION_DAYS,
      supportedExtensions: SUPPORTED_EXT_LIST,
    });
  });

  app.get('/api/samples', (_req: Request, res: Response) => {
    res.json({ samples: listSampleLogs() });
  });

  app.post(
    '/api/analyze/upload',
    analysisLimiter,
    upload.single('file'),
    async (req: Request, res: Response) => {
      try {
        if (!req.file) {
          res.status(400).json({ error: 'No log file was provided.' });
          return;
        }
        const safeName = sanitizeFileName(req.file.originalname);
        const rawBuffer = validateLogBuffer(req.file.buffer, safeName);
        const forceLocalMode = req.body?.mode === 'local';
        const fileSizeBytes = req.file.size;

        await handleStreamableAnalysis(req, res, (onProgress) =>
          runFullAnalysisPipeline({
            rawBuffer,
            fileName: safeName,
            fileSizeBytes,
            ownerId: getRequestSessionId(req),
            forceLocalMode,
            onProgress,
          })
        );
      } catch (err) {
        const formatted = formatApiError(err);
        res.status(formatted.status).json({ error: formatted.message });
      }
    }
  );

  app.post('/api/analyze/paste', async (req: Request, res: Response) => {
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

      await handleStreamableAnalysis(req, res, (onProgress) =>
        runFullAnalysisPipeline({
          rawBuffer: buf,
          fileName: safeName,
          fileSizeBytes: buf.byteLength,
          ownerId: getRequestSessionId(req),
          forceLocalMode,
          onProgress,
        })
      );
    } catch (err) {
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

      await handleStreamableAnalysis(req, res, (onProgress) =>
        runFullAnalysisPipeline({
          rawBuffer: Buffer.from(sample.content, 'utf8'),
          fileName: sample.meta.fileName,
          fileSizeBytes: sample.sizeBytes,
          ownerId: getRequestSessionId(req),
          forceLocalMode,
          onProgress,
        })
      );
    } catch (err) {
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
      const updatedReport = await generateRootCauseAnalysis(
        record.fileName,
        record.logEntries,
        record.summary,
        record.errorClusters,
        record.anomalies,
        record.correlationChains,
        { forceLocalMode }
      );

      const updated: InvestigationRecord = {
        ...record,
        rootCauseReport: updatedReport,
      };
      updateInvestigationReport(updated, ownerId, orgId);
      res.json({ investigation: attachLiveIntelligence(updated, ownerId, orgId) });
    } catch (err) {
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

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const formatted = formatApiError(err);
    res.status(formatted.status).json({ error: formatted.message });
  });

  const httpServer = http.createServer(app);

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
}

startServer();
