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
  InvestigationRecord,
  InvestigationStatus,
} from './src/types/logsense.ts';
import { answerLogQuestion, generateRootCauseAnalysis } from './server/modules/aiAnalyzer.ts';
import {
  clearChatMessages,
  deleteInvestigation,
  findSimilarInvestigations,
  getInvestigationById,
  listInvestigations,
  saveChatMessage,
  saveInvestigation,
  updateInvestigationReport,
  updateInvestigationStatus,
} from './server/modules/database.ts';
import {
  csrfOriginCheck,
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
import { redactText } from './server/modules/secretRedactor.ts';
import {
  formatTimelineAsCsv,
  formatTimelineAsJson,
  formatTimelineAsMarkdown,
  reconstructIncidentTimeline,
} from './src/lib/timelineReconstructor.ts';

dotenv.config();

const PORT = Number(process.env.PORT) || 3000;
const MAX_UPLOAD_BYTES = 15 * 1024 * 1024; // 15 MB
const STREAM_CHUNK_BYTES = 256 * 1024; // 256 KB
const ALLOWED_EXTENSIONS = new Set(['.log', '.txt', '.csv', '.json', '.jsonl', '.ndjson']);
const SUPPORTED_EXT_LIST = Array.from(ALLOWED_EXTENSIONS);
const VALID_STATUSES = new Set<InvestigationStatus>(['open', 'investigating', 'resolved']);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_UPLOAD_BYTES,
    files: 1,
  },
});

function isGeminiConfigured(): boolean {
  const key = process.env.GEMINI_API_KEY?.trim();
  return Boolean(key && key !== 'MY_GEMINI_API_KEY');
}

const BINARY_SIGNATURES: Array<{ label: string; bytes: number[] }> = [
  { label: 'PDF document', bytes: [0x25, 0x50, 0x44, 0x46, 0x2d] },
  { label: 'ZIP / Office archive', bytes: [0x50, 0x4b, 0x03, 0x04] },
  { label: 'PNG image', bytes: [0x89, 0x50, 0x4e, 0x47] },
  { label: 'JPEG image', bytes: [0xff, 0xd8, 0xff] },
  { label: 'GIF image', bytes: [0x47, 0x49, 0x46, 0x38] },
  { label: 'GZIP archive', bytes: [0x1f, 0x8b] },
  { label: 'ELF executable', bytes: [0x7f, 0x45, 0x4c, 0x46] },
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

  const sampleSlice = buffer.subarray(0, Math.min(buffer.byteLength, 16384));
  if (sampleSlice.includes(0)) {
    throw new Error(
      'Binary files are not supported. Please upload UTF-8 text logs (.log, .txt, .csv, .json, .jsonl, .ndjson).'
    );
  }

  // Count non-printable control bytes (excluding tab, LF, CR, FF)
  let controlCount = 0;
  for (let i = 0; i < sampleSlice.length; i++) {
    const b = sampleSlice[i];
    if ((b < 0x09) || (b > 0x0d && b < 0x20 && b !== 0x1b)) {
      controlCount++;
    }
  }
  if (sampleSlice.length > 0 && controlCount / sampleSlice.length > 0.05) {
    throw new Error(
      'File contains excessive non-printable binary characters. Please upload UTF-8 text or JSON logs.'
    );
  }

  // Validate UTF-8 encoding across the sample slice (avoid cutting mid-character at the end)
  const checkSlice =
    buffer.byteLength > sampleSlice.length
      ? sampleSlice.subarray(0, Math.max(0, sampleSlice.length - 4))
      : sampleSlice;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(checkSlice);
  } catch {
    throw new Error(
      'Unsupported character encoding. Please convert the log file to UTF-8 and try again.'
    );
  }

  return buffer;
}

async function* chunkBufferLines(
  buffer: Buffer,
  tracker: { count: number; types: Set<string> }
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
      yield lines.map((line) => redactText(line, tracker)).join('\n') + '\n';
    }
  }
  const tail = carry + decoder.decode();
  if (tail.length > 0) {
    yield redactText(tail, tracker);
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
  const redactionTracker = { count: 0, types: new Set<string>() };

  onProgress?.(
    'parsing',
    'Detecting format & extracting fields',
    `Parsing ${fileName} in ${Math.round(STREAM_CHUNK_BYTES / 1024)} KB chunks`,
    28
  );
  const parsed = await parseLogStream(
    chunkBufferLines(rawBuffer, redactionTracker),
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
  const redaction = {
    redactionCount: redactionTracker.count,
    redactionTypes: Array.from(redactionTracker.types),
  };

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

  const record: InvestigationRecord = {
    id: crypto.randomUUID(),
    fileName,
    fileFormat: parsed.detectedFormat,
    fileSizeBytes,
    status: hasFailures ? 'investigating' : 'resolved',
    createdAt: new Date().toISOString(),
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

  saveInvestigation(record, ownerId);

  return {
    ...record,
    reconstructedTimeline: reconstructIncidentTimeline(record.logEntries, record.anomalies),
  };
}

function formatApiError(err: unknown): { status: number; message: string } {
  const msg = err instanceof Error ? err.message : 'Unexpected server error';
  if (/file too large/i.test(msg)) {
    return { status: 413, message: 'Uploaded file exceeds the 15 MB size limit.' };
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
  return { status: 500, message: msg };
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
  app.use(express.json({ limit: '5mb' }));
  app.use('/api', sessionMiddleware, csrfOriginCheck);

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      ok: true,
      geminiConfigured: isGeminiConfigured(),
      maxUploadMb: 15,
      supportedExtensions: SUPPORTED_EXT_LIST,
    });
  });

  app.get('/api/samples', (_req: Request, res: Response) => {
    res.json({ samples: listSampleLogs() });
  });

  app.post(
    '/api/analyze/upload',
    upload.single('file'),
    async (req: Request, res: Response) => {
      try {
        if (!req.file) {
          res.status(400).json({ error: 'No log file was provided.' });
          return;
        }
        const rawBuffer = validateLogBuffer(req.file.buffer, req.file.originalname);
        const forceLocalMode = req.body?.mode === 'local';
        const fileName = path.basename(req.file.originalname);
        const fileSizeBytes = req.file.size;

        await handleStreamableAnalysis(req, res, (onProgress) =>
          runFullAnalysisPipeline({
            rawBuffer,
            fileName,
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
          ? path.basename(req.body.fileName.trim())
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

  app.post('/api/analyze/sample/:sampleId', async (req: Request, res: Response) => {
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

  app.get('/api/investigations', (req: Request, res: Response) => {
    try {
      const items = listInvestigations(getRequestSessionId(req));
      res.json({ investigations: items });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.get('/api/investigations/:id', (req: Request, res: Response) => {
    try {
      const record = getInvestigationById(
        String(req.params.id),
        getRequestSessionId(req)
      );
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
      if (!record.reconstructedTimeline) {
        record.reconstructedTimeline = reconstructIncidentTimeline(
          record.logEntries,
          record.anomalies
        );
      }
      res.json({ investigation: record });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.patch('/api/investigations/:id/status', (req: Request, res: Response) => {
    try {
      const status = req.body?.status as InvestigationStatus;
      if (!VALID_STATUSES.has(status)) {
        res.status(400).json({ error: 'Invalid status. Expected open, investigating, or resolved.' });
        return;
      }
      const updated = updateInvestigationStatus(
        String(req.params.id),
        getRequestSessionId(req),
        status
      );
      if (!updated) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }
      res.json({ investigation: updated });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.post('/api/investigations/:id/reanalyze', async (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const record = getInvestigationById(String(req.params.id), ownerId);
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
      updateInvestigationReport(updated, ownerId);
      res.json({ investigation: updated });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.delete('/api/investigations/:id', (req: Request, res: Response) => {
    try {
      const deleted = deleteInvestigation(
        String(req.params.id),
        getRequestSessionId(req)
      );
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

  app.post('/api/investigations/:id/chat', async (req: Request, res: Response) => {
    try {
      const ownerId = getRequestSessionId(req);
      const record = getInvestigationById(String(req.params.id), ownerId);
      if (!record) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }

      const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
      if (!question) {
        res.status(400).json({ error: 'Question cannot be empty.' });
        return;
      }
      if (question.length > 2000) {
        res.status(400).json({ error: 'Question exceeds 2000 character limit.' });
        return;
      }
      const forceLocalMode = req.body?.mode === 'local';

      const relatedInvestigations = findSimilarInvestigations(
        ownerId,
        record.id,
        record.rootCauseReport.probableRootCause,
        record.errorClusters.map((c) => c.template)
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

      saveChatMessage(record.id, ownerId, userMsg);
      saveChatMessage(record.id, ownerId, assistantMsg);

      res.json({
        messages: [...record.chatMessages, userMsg, assistantMsg],
        latest: assistantMsg,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.delete('/api/investigations/:id/chat', (req: Request, res: Response) => {
    try {
      const cleared = clearChatMessages(
        String(req.params.id),
        getRequestSessionId(req)
      );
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

  app.get('/api/investigations/:id/timeline', (req: Request, res: Response) => {
    try {
      const record = getInvestigationById(
        String(req.params.id),
        getRequestSessionId(req)
      );
      if (!record) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
      }
      const timeline =
        record.reconstructedTimeline ??
        reconstructIncidentTimeline(record.logEntries, record.anomalies);
      const rawFormat = String(req.query.format ?? 'json').toLowerCase();
      const safeDownloadName = record.fileName.replace(/[^A-Za-z0-9_.-]/g, '_');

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

  app.get('/api/investigations/:id/report.pdf', async (req: Request, res: Response) => {
    try {
      const record = getInvestigationById(
        String(req.params.id),
        getRequestSessionId(req)
      );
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
      const safeDownloadName = record.fileName.replace(/[^A-Za-z0-9_.-]/g, '_');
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
