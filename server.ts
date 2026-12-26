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
  deleteInvestigation,
  getInvestigationById,
  listInvestigations,
  saveChatMessage,
  saveInvestigation,
  updateInvestigationReport,
  updateInvestigationStatus,
} from './server/modules/database.ts';
import { analyzeLogMetrics } from './server/modules/errorDetector.ts';
import { parseLogContent } from './server/modules/logParser.ts';
import {
  buildCausalityGraph,
  buildCorrelationChains,
  clusterErrorPatterns,
  detectFrequencyAnomalies,
} from './server/modules/patternDetector.ts';
import { buildInvestigationPdfBuffer } from './server/modules/reportGenerator.ts';
import { listSampleLogs, readSampleLogContent } from './server/modules/sampleLogs.ts';
import { redactLines } from './server/modules/secretRedactor.ts';

dotenv.config();

const PORT = Number(process.env.PORT) || 3000;
const MAX_UPLOAD_BYTES = 15 * 1024 * 1024; // 15 MB
const ALLOWED_EXTENSIONS = new Set(['.log', '.txt', '.csv']);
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

function validateLogBuffer(buffer: Buffer, originalName: string): string {
  const ext = path.extname(originalName).toLowerCase();
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    throw new Error('Unsupported file format. Please upload a .log, .txt, or .csv file.');
  }
  if (buffer.byteLength === 0) {
    throw new Error('The uploaded file is empty.');
  }
  const sampleSlice = buffer.subarray(0, Math.min(buffer.byteLength, 8192));
  if (sampleSlice.includes(0)) {
    throw new Error(
      'Binary files are not supported. Please upload plain-text .log, .txt, or .csv logs.'
    );
  }
  return buffer.toString('utf8');
}

type ProgressCallback = (
  stage: AnalysisStageId,
  label: string,
  detail: string,
  percent: number
) => void;

async function runFullAnalysisPipeline(params: {
  rawContent: string;
  fileName: string;
  fileSizeBytes: number;
  forceLocalMode?: boolean;
  onProgress?: ProgressCallback;
}): Promise<InvestigationRecord> {
  const { rawContent, fileName, fileSizeBytes, forceLocalMode, onProgress } = params;

  onProgress?.(
    'reading',
    'Reading log entries',
    `Validating ${fileName} and scrubbing sensitive tokens`,
    12
  );
  const rawLines = rawContent.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const { cleaned, summary: redaction } = redactLines(rawLines);
  const sanitizedContent = cleaned.join('\n');

  onProgress?.(
    'parsing',
    'Extracting timestamps and severity',
    `Normalizing ${rawLines.length.toLocaleString()} raw line(s)`,
    28
  );
  const parsed = parseLogContent(sanitizedContent, fileName);

  const { summary, timeSeries } = analyzeLogMetrics(
    parsed.entries,
    parsed.totalRawLines,
    parsed.malformedLineCount
  );

  onProgress?.(
    'patterns',
    'Detecting recurring patterns',
    `Clustering ${summary.severityCounts.ERROR + summary.severityCounts.CRITICAL + summary.severityCounts.FATAL} failure events`,
    46
  );
  const errorClusters = clusterErrorPatterns(parsed.entries);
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

  saveInvestigation(record);

  return record;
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
  if (/empty|unsupported|binary|no parseable|whitespace|csv file contains/i.test(msg)) {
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

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      ok: true,
      geminiConfigured: isGeminiConfigured(),
      maxUploadMb: 15,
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
        const rawContent = validateLogBuffer(req.file.buffer, req.file.originalname);
        const forceLocalMode = req.body?.mode === 'local';
        const fileName = path.basename(req.file.originalname);
        const fileSizeBytes = req.file.size;

        await handleStreamableAnalysis(req, res, (onProgress) =>
          runFullAnalysisPipeline({
            rawContent,
            fileName,
            fileSizeBytes,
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
          rawContent: content,
          fileName: safeName,
          fileSizeBytes: buf.byteLength,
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
          rawContent: sample.content,
          fileName: sample.meta.fileName,
          fileSizeBytes: sample.sizeBytes,
          forceLocalMode,
          onProgress,
        })
      );
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.get('/api/investigations', (_req: Request, res: Response) => {
    try {
      const items = listInvestigations();
      res.json({ investigations: items });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.get('/api/investigations/:id', (req: Request, res: Response) => {
    try {
      const record = getInvestigationById(String(req.params.id));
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
      const updated = updateInvestigationStatus(String(req.params.id), status);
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
      const record = getInvestigationById(String(req.params.id));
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
      updateInvestigationReport(updated);
      res.json({ investigation: updated });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.delete('/api/investigations/:id', (req: Request, res: Response) => {
    try {
      const deleted = deleteInvestigation(String(req.params.id));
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
      const record = getInvestigationById(String(req.params.id));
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
      });

      const assistantMsg: ChatMessage = {
        id: crypto.randomUUID(),
        role: 'assistant',
        content: reply.answer,
        citations: reply.citations,
        mode: reply.mode,
        createdAt: new Date().toISOString(),
      };

      saveChatMessage(record.id, userMsg);
      saveChatMessage(record.id, assistantMsg);

      res.json({
        messages: [...record.chatMessages, userMsg, assistantMsg],
        latest: assistantMsg,
      });
    } catch (err) {
      const formatted = formatApiError(err);
      res.status(formatted.status).json({ error: formatted.message });
    }
  });

  app.get('/api/investigations/:id/report.pdf', async (req: Request, res: Response) => {
    try {
      const record = getInvestigationById(String(req.params.id));
      if (!record) {
        res.status(404).json({ error: 'Investigation not found.' });
        return;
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
