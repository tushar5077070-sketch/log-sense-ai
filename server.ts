import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import type { ChatMessage, InvestigationRecord } from './src/types/logsense.js';
import { answerLogQuestion, generateRootCauseAnalysis } from './server/modules/aiAnalyzer.js';
import {
  deleteInvestigation,
  getInvestigationById,
  listInvestigations,
  saveChatMessage,
  saveInvestigation,
  updateInvestigationReport,
} from './server/modules/database.js';
import { analyzeLogMetrics } from './server/modules/errorDetector.js';
import { parseLogContent } from './server/modules/logParser.js';
import {
  buildCorrelationChains,
  clusterErrorPatterns,
  detectFrequencyAnomalies,
} from './server/modules/patternDetector.js';
import { buildInvestigationPdfBuffer } from './server/modules/reportGenerator.js';
import { listSampleLogs, readSampleLogContent } from './server/modules/sampleLogs.js';
import { redactLines } from './server/modules/secretRedactor.js';

dotenv.config();

const PORT = 3000;
const MAX_UPLOAD_BYTES = 15 * 1024 * 1024; // 15 MB
const ALLOWED_EXTENSIONS = new Set(['.log', '.txt', '.csv']);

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
  // Reject binary files containing NUL bytes
  const sampleSlice = buffer.subarray(0, Math.min(buffer.byteLength, 8192));
  if (sampleSlice.includes(0)) {
    throw new Error('Binary files are not supported. Please upload plain-text .log, .txt, or .csv logs.');
  }
  return buffer.toString('utf8');
}

async function runFullAnalysisPipeline(params: {
  rawContent: string;
  fileName: string;
  fileSizeBytes: number;
  forceLocalMode?: boolean;
}): Promise<InvestigationRecord> {
  const { rawContent, fileName, fileSizeBytes, forceLocalMode } = params;

  // Step 1: Scrub common secrets & tokens before parsing, storing, or AI inspection
  const rawLines = rawContent.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const { cleaned, summary: redaction } = redactLines(rawLines);
  const sanitizedContent = cleaned.join('\n');

  // Step 2: Parse & normalize log entries
  const parsed = parseLogContent(sanitizedContent, fileName);

  // Step 3: Compute severity metrics & time-series trends
  const { summary, timeSeries } = analyzeLogMetrics(
    parsed.entries,
    parsed.totalRawLines,
    parsed.malformedLineCount
  );

  // Step 4: Pattern clustering (TF-IDF + cosine), Z-score anomalies & correlation chains
  const errorClusters = clusterErrorPatterns(parsed.entries);
  const anomalies = detectFrequencyAnomalies(timeSeries, parsed.entries);
  const correlationChains = buildCorrelationChains(parsed.entries);

  // Step 5: Root cause analysis (Gemini Interactions API or Local Rule-Based Mode)
  const rootCauseReport = await generateRootCauseAnalysis(
    fileName,
    parsed.entries,
    summary,
    errorClusters,
    anomalies,
    correlationChains,
    { forceLocalMode }
  );

  const record: InvestigationRecord = {
    id: crypto.randomUUID(),
    fileName,
    fileFormat: parsed.detectedFormat,
    fileSizeBytes,
    createdAt: new Date().toISOString(),
    summary,
    timeSeries,
    errorClusters,
    anomalies,
    correlationChains,
    redaction,
    rootCauseReport,
    logEntries: parsed.entries,
    chatMessages: [],
  };

  // Step 6: Persist investigation in SQLite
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
      message: 'Gemini API rejected the request (403). Please verify your GEMINI_API_KEY in Settings > Secrets.',
    };
  }
  if (/API_KEY_INVALID|401/i.test(msg)) {
    return {
      status: 401,
      message: 'Gemini API key is invalid. Please check your GEMINI_API_KEY in Settings > Secrets.',
    };
  }
  if (/RESOURCE_EXHAUSTED|429/i.test(msg)) {
    return {
      status: 429,
      message: 'Gemini API rate limit reached (429). Retry shortly or run Local Rule-Based Analysis Mode.',
    };
  }
  if (
    /empty|unsupported|binary|no parseable|whitespace|csv file contains/i.test(msg)
  ) {
    return { status: 400, message: msg };
  }
  return { status: 500, message: msg };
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
        const record = await runFullAnalysisPipeline({
          rawContent,
          fileName: path.basename(req.file.originalname),
          fileSizeBytes: req.file.size,
          forceLocalMode,
        });
        res.status(201).json({ investigation: record });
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

      const record = await runFullAnalysisPipeline({
        rawContent: content,
        fileName: safeName,
        fileSizeBytes: buf.byteLength,
        forceLocalMode,
      });
      res.status(201).json({ investigation: record });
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
      const record = await runFullAnalysisPipeline({
        rawContent: sample.content,
        fileName: sample.meta.fileName,
        fileSizeBytes: sample.sizeBytes,
        forceLocalMode,
      });
      res.status(201).json({ investigation: record });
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
      res.json({ investigation: record });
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

  // Multer & Express error middleware
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const formatted = formatApiError(err);
    res.status(formatted.status).json({ error: formatted.message });
  });

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  // Ensure data directory exists on startup
  const dataDir = path.resolve(process.cwd(), 'data');
  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`LogSense AI server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
