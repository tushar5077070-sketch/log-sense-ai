import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  ChatMessage,
  InvestigationListItem,
  InvestigationRecord,
  InvestigationStatus,
} from '../../src/types/logsense.ts';

function resolveWritableDataDir(): string {
  const primary = path.resolve(process.cwd(), 'data');
  try {
    if (!fs.existsSync(primary)) {
      fs.mkdirSync(primary, { recursive: true });
    }
    fs.accessSync(primary, fs.constants.W_OK);
    return primary;
  } catch {
    const fallback = path.join('/tmp', 'logsense-data');
    if (!fs.existsSync(fallback)) {
      fs.mkdirSync(fallback, { recursive: true });
    }
    return fallback;
  }
}

let dbInstance: DatabaseSync | null = null;

function getDb(): DatabaseSync {
  if (dbInstance) return dbInstance;

  const dataDir = resolveWritableDataDir();
  const dbPath = path.join(dataDir, 'logsense.db');
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS investigations (
      id TEXT PRIMARY KEY,
      file_name TEXT NOT NULL,
      file_format TEXT NOT NULL,
      file_size_bytes INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'investigating',
      created_at TEXT NOT NULL,
      total_entries INTEGER NOT NULL,
      error_count INTEGER NOT NULL,
      critical_count INTEGER NOT NULL,
      warning_count INTEGER NOT NULL,
      analysis_mode TEXT NOT NULL,
      probable_root_cause TEXT NOT NULL,
      confidence_level TEXT NOT NULL,
      payload_json TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS chat_messages (
      id TEXT PRIMARY KEY,
      investigation_id TEXT NOT NULL,
      role TEXT NOT NULL,
      content TEXT NOT NULL,
      citations_json TEXT NOT NULL,
      mode TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_investigations_created
      ON investigations(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_chat_investigation
      ON chat_messages(investigation_id, created_at ASC);
  `);

  // Safe migration for existing databases created before status column existed
  const cols = db.prepare(`PRAGMA table_info(investigations)`).all() as Array<{ name: string }>;
  if (!cols.some((c) => c.name === 'status')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN status TEXT NOT NULL DEFAULT 'investigating';`);
  }

  dbInstance = db;
  return db;
}

/**
 * Persists a completed investigation record into SQLite.
 * Caps stored raw log entries at 3,000 lines in SQLite payload to keep history fast.
 */
export function saveInvestigation(record: InvestigationRecord): void {
  const db = getDb();
  const compactRecord: InvestigationRecord = {
    ...record,
    status: record.status ?? 'investigating',
    logEntries: record.logEntries.slice(0, 3000),
    chatMessages: [],
  };

  const stmt = db.prepare(`
    INSERT OR REPLACE INTO investigations (
      id, file_name, file_format, file_size_bytes, status, created_at,
      total_entries, error_count, critical_count, warning_count,
      analysis_mode, probable_root_cause, confidence_level, payload_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const errorCount = record.summary.severityCounts.ERROR;
  const criticalCount =
    record.summary.severityCounts.CRITICAL + record.summary.severityCounts.FATAL;
  const warningCount = record.summary.severityCounts.WARNING;

  stmt.run(
    record.id,
    record.fileName,
    record.fileFormat,
    record.fileSizeBytes,
    compactRecord.status,
    record.createdAt,
    record.summary.totalEntries,
    errorCount,
    criticalCount,
    warningCount,
    record.rootCauseReport.mode,
    record.rootCauseReport.probableRootCause,
    record.rootCauseReport.confidence.level,
    JSON.stringify(compactRecord)
  );
}

/**
 * Lists saved investigations sorted by newest first.
 */
export function listInvestigations(): InvestigationListItem[] {
  const db = getDb();
  const stmt = db.prepare(`
    SELECT
      id, file_name, file_format, file_size_bytes, status, created_at,
      total_entries, error_count, critical_count, warning_count,
      analysis_mode, probable_root_cause, confidence_level
    FROM investigations
    ORDER BY created_at DESC
    LIMIT 100
  `);

  const rows = stmt.all() as Array<{
    id: string;
    file_name: string;
    file_format: string;
    file_size_bytes: number;
    status: InvestigationStatus | null;
    created_at: string;
    total_entries: number;
    error_count: number;
    critical_count: number;
    warning_count: number;
    analysis_mode: 'gemini' | 'local-heuristic';
    probable_root_cause: string;
    confidence_level: 'High' | 'Medium' | 'Low';
  }>;

  return rows.map((r) => ({
    id: r.id,
    fileName: r.file_name,
    fileFormat: r.file_format,
    fileSizeBytes: r.file_size_bytes,
    status: r.status ?? 'investigating',
    createdAt: r.created_at,
    totalEntries: r.total_entries,
    errorCount: r.error_count,
    criticalCount: r.critical_count,
    warningCount: r.warning_count,
    analysisMode: r.analysis_mode,
    probableRootCause: r.probable_root_cause,
    confidenceLevel: r.confidence_level,
  }));
}

/**
 * Retrieves a complete investigation record and its Q&A chat history by ID.
 */
export function getInvestigationById(id: string): InvestigationRecord | null {
  const db = getDb();
  const stmt = db.prepare(`SELECT status, payload_json FROM investigations WHERE id = ?`);
  const row = stmt.get(id) as
    | { status: InvestigationStatus | null; payload_json: string }
    | undefined;
  if (!row) return null;

  const parsed = JSON.parse(row.payload_json) as InvestigationRecord;
  parsed.status = row.status ?? parsed.status ?? 'investigating';

  const chatStmt = db.prepare(`
    SELECT id, role, content, citations_json, mode, created_at
    FROM chat_messages
    WHERE investigation_id = ?
    ORDER BY created_at ASC
  `);
  const chatRows = chatStmt.all(id) as Array<{
    id: string;
    role: 'user' | 'assistant';
    content: string;
    citations_json: string;
    mode: 'gemini' | 'local-heuristic' | null;
    created_at: string;
  }>;

  parsed.chatMessages = chatRows.map((c) => ({
    id: c.id,
    role: c.role,
    content: c.content,
    citations: JSON.parse(c.citations_json) as number[],
    mode: c.mode ?? undefined,
    createdAt: c.created_at,
  }));

  return parsed;
}

/**
 * Updates investigation workflow status (open / investigating / resolved).
 */
export function updateInvestigationStatus(
  id: string,
  status: InvestigationStatus
): InvestigationRecord | null {
  const existing = getInvestigationById(id);
  if (!existing) return null;

  const updated: InvestigationRecord = { ...existing, status };
  const db = getDb();
  const stmt = db.prepare(
    `UPDATE investigations SET status = ?, payload_json = ? WHERE id = ?`
  );
  const compact: InvestigationRecord = {
    ...updated,
    logEntries: updated.logEntries.slice(0, 3000),
    chatMessages: [],
  };
  stmt.run(status, JSON.stringify(compact), id);
  return updated;
}

/**
 * Appends a chat message for an existing investigation.
 */
export function saveChatMessage(investigationId: string, msg: ChatMessage): void {
  const db = getDb();
  const stmt = db.prepare(`
    INSERT INTO chat_messages (
      id, investigation_id, role, content, citations_json, mode, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  stmt.run(
    msg.id,
    investigationId,
    msg.role,
    msg.content,
    JSON.stringify(msg.citations ?? []),
    msg.mode ?? null,
    msg.createdAt
  );
}

/**
 * Updates the root cause report on an existing investigation (e.g. re-run with Gemini or Local mode).
 */
export function updateInvestigationReport(record: InvestigationRecord): void {
  saveInvestigation(record);
}

/**
 * Deletes an investigation by ID.
 */
export function deleteInvestigation(id: string): boolean {
  const db = getDb();
  const stmt = db.prepare(`DELETE FROM investigations WHERE id = ?`);
  const res = stmt.run(id);
  return Number(res.changes ?? 0) > 0;
}
