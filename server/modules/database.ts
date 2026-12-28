import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  ChatMessage,
  InvestigationListItem,
  InvestigationRecord,
  InvestigationStatus,
  ParsedLogEntry,
  RelatedInvestigationRef,
} from '../../src/types/logsense.ts';

const MAX_STORED_ENTRIES = 5000;

/**
 * Retains all important failure entries (FATAL, CRITICAL, ERROR, WARNING, UNKNOWN)
 * before sampling INFO/DEBUG entries when an investigation exceeds SQLite storage cap,
 * ensuring critical log lines are never silently discarded.
 */
function compactEntriesForStorage(entries: ParsedLogEntry[]): {
  stored: ParsedLogEntry[];
  compactedFromCount: number;
} {
  if (entries.length <= MAX_STORED_ENTRIES) {
    return { stored: entries, compactedFromCount: 0 };
  }

  const criticalOrError = entries.filter(
    (e) => e.level === 'FATAL' || e.level === 'CRITICAL' || e.level === 'ERROR'
  );
  const warningOrUnknown = entries.filter(
    (e) => e.level === 'WARNING' || e.level === 'UNKNOWN' || e.isMalformed
  );
  const routine = entries.filter(
    (e) =>
      e.level !== 'FATAL' &&
      e.level !== 'CRITICAL' &&
      e.level !== 'ERROR' &&
      e.level !== 'WARNING' &&
      e.level !== 'UNKNOWN' &&
      !e.isMalformed
  );

  const selected = new Map<number, ParsedLogEntry>();
  for (const e of criticalOrError) {
    if (selected.size >= MAX_STORED_ENTRIES) break;
    selected.set(e.lineNumber, e);
  }
  for (const e of warningOrUnknown) {
    if (selected.size >= MAX_STORED_ENTRIES) break;
    selected.set(e.lineNumber, e);
  }
  const remaining = MAX_STORED_ENTRIES - selected.size;
  if (remaining > 0 && routine.length > 0) {
    const step = routine.length / remaining;
    for (let i = 0; i < remaining; i++) {
      const candidate = routine[Math.min(routine.length - 1, Math.floor(i * step))];
      selected.set(candidate.lineNumber, candidate);
    }
  }

  const stored = Array.from(selected.values()).sort((a, b) => a.lineNumber - b.lineNumber);
  return { stored, compactedFromCount: entries.length };
}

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
      owner_id TEXT NOT NULL DEFAULT 'legacy',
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
      meta_json TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_investigations_created
      ON investigations(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_chat_investigation
      ON chat_messages(investigation_id, created_at ASC);
  `);

  // Safe migrations for existing databases
  const cols = db.prepare(`PRAGMA table_info(investigations)`).all() as Array<{ name: string }>;
  if (!cols.some((c) => c.name === 'status')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN status TEXT NOT NULL DEFAULT 'investigating';`);
  }
  if (!cols.some((c) => c.name === 'owner_id')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'legacy';`);
  }
  db.exec(`
    CREATE INDEX IF NOT EXISTS idx_investigations_owner_created
      ON investigations(owner_id, created_at DESC);
  `);

  const chatCols = db.prepare(`PRAGMA table_info(chat_messages)`).all() as Array<{ name: string }>;
  if (!chatCols.some((c) => c.name === 'meta_json')) {
    db.exec(`ALTER TABLE chat_messages ADD COLUMN meta_json TEXT;`);
  }

  dbInstance = db;
  return db;
}

/**
 * Persists a completed investigation record into SQLite scoped strictly to ownerId.
 */
export function saveInvestigation(record: InvestigationRecord, ownerId: string): void {
  const db = getDb();
  const { stored, compactedFromCount } = compactEntriesForStorage(record.logEntries);
  const compactRecord: InvestigationRecord = {
    ...record,
    status: record.status ?? 'investigating',
    summary: {
      ...record.summary,
      storedEntryCount: stored.length,
      compactedFromCount: compactedFromCount > 0 ? compactedFromCount : undefined,
    },
    logEntries: stored,
    chatMessages: [],
  };

  const stmt = db.prepare(`
    INSERT INTO investigations (
      id, owner_id, file_name, file_format, file_size_bytes, status, created_at,
      total_entries, error_count, critical_count, warning_count,
      analysis_mode, probable_root_cause, confidence_level, payload_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      file_name = excluded.file_name,
      file_format = excluded.file_format,
      file_size_bytes = excluded.file_size_bytes,
      status = excluded.status,
      total_entries = excluded.total_entries,
      error_count = excluded.error_count,
      critical_count = excluded.critical_count,
      warning_count = excluded.warning_count,
      analysis_mode = excluded.analysis_mode,
      probable_root_cause = excluded.probable_root_cause,
      confidence_level = excluded.confidence_level,
      payload_json = excluded.payload_json
    WHERE investigations.owner_id = excluded.owner_id
  `);

  const errorCount = record.summary.severityCounts.ERROR;
  const criticalCount =
    record.summary.severityCounts.CRITICAL + record.summary.severityCounts.FATAL;
  const warningCount = record.summary.severityCounts.WARNING;

  stmt.run(
    record.id,
    ownerId,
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
 * Lists saved investigations belonging strictly to ownerId, sorted by newest first.
 */
export function listInvestigations(ownerId: string): InvestigationListItem[] {
  const db = getDb();
  const stmt = db.prepare(`
    SELECT
      id, file_name, file_format, file_size_bytes, status, created_at,
      total_entries, error_count, critical_count, warning_count,
      analysis_mode, probable_root_cause, confidence_level
    FROM investigations
    WHERE owner_id = ?
    ORDER BY created_at DESC
    LIMIT 100
  `);

  const rows = stmt.all(ownerId) as Array<{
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

interface StoredChatMeta {
  answerable?: boolean;
  missingEvidence?: string;
  evidenceSnippets?: ChatMessage['evidenceSnippets'];
  suggestedFollowUps?: string[];
  relatedInvestigations?: RelatedInvestigationRef[];
}

/**
 * Retrieves a complete investigation record and its Q&A chat history by ID and ownerId.
 */
export function getInvestigationById(
  id: string,
  ownerId: string
): InvestigationRecord | null {
  const db = getDb();
  const stmt = db.prepare(
    `SELECT status, payload_json FROM investigations WHERE id = ? AND owner_id = ?`
  );
  const row = stmt.get(id, ownerId) as
    | { status: InvestigationStatus | null; payload_json: string }
    | undefined;
  if (!row) return null;

  const parsed = JSON.parse(row.payload_json) as InvestigationRecord;
  parsed.status = row.status ?? parsed.status ?? 'investigating';

  const chatStmt = db.prepare(`
    SELECT id, role, content, citations_json, mode, meta_json, created_at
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
    meta_json: string | null;
    created_at: string;
  }>;

  parsed.chatMessages = chatRows.map((c) => {
    let meta: StoredChatMeta = {};
    if (c.meta_json) {
      try {
        meta = JSON.parse(c.meta_json) as StoredChatMeta;
      } catch {
        meta = {};
      }
    }
    return {
      id: c.id,
      role: c.role,
      content: c.content,
      citations: JSON.parse(c.citations_json) as number[],
      mode: c.mode ?? undefined,
      answerable: meta.answerable,
      missingEvidence: meta.missingEvidence,
      evidenceSnippets: meta.evidenceSnippets,
      suggestedFollowUps: meta.suggestedFollowUps,
      relatedInvestigations: meta.relatedInvestigations,
      createdAt: c.created_at,
    };
  });

  return parsed;
}

/**
 * Finds similar past investigations strictly within the SAME user/session (ownerId)
 * to answer "Have we seen this issue before?" without leaking across sessions.
 */
export function findSimilarInvestigations(
  ownerId: string,
  currentId: string,
  probableRootCause: string,
  clusterTemplates: string[]
): RelatedInvestigationRef[] {
  const db = getDb();
  const stmt = db.prepare(`
    SELECT id, file_name, created_at, probable_root_cause, payload_json
    FROM investigations
    WHERE owner_id = ? AND id != ?
    ORDER BY created_at DESC
    LIMIT 30
  `);
  const rows = stmt.all(ownerId, currentId) as Array<{
    id: string;
    file_name: string;
    created_at: string;
    probable_root_cause: string;
    payload_json: string;
  }>;

  const tokenize = (text: string) =>
    new Set(
      text
        .toLowerCase()
        .replace(/[^a-z0-9_]+/g, ' ')
        .split(/\s+/)
        .filter(
          (w) =>
            w.length >= 4 &&
            !['error', 'failed', 'failure', 'with', 'from', 'that', 'this', 'have', 'been', 'were', 'when', 'logs', 'service', 'application', 'detected'].includes(w)
        )
    );

  const curCauseTokens = tokenize(probableRootCause);
  const curTemplateTokens = tokenize(clusterTemplates.slice(0, 6).join(' '));
  const curAll = new Set([...curCauseTokens, ...curTemplateTokens]);
  if (curAll.size === 0) return [];

  const matches: Array<{ ref: RelatedInvestigationRef; score: number }> = [];
  for (const row of rows) {
    let pastTemplates: string[] = [];
    try {
      const parsed = JSON.parse(row.payload_json) as {
        errorClusters?: Array<{ template?: string; sampleMessage?: string }>;
      };
      pastTemplates = (parsed.errorClusters ?? [])
        .slice(0, 6)
        .map((c) => `${c.template ?? ''} ${c.sampleMessage ?? ''}`);
    } catch {
      pastTemplates = [];
    }

    const pastTokens = tokenize(`${row.probable_root_cause} ${pastTemplates.join(' ')}`);
    const shared: string[] = [];
    for (const tok of curAll) {
      if (pastTokens.has(tok)) shared.push(tok);
    }
    const unionSize = new Set([...curAll, ...pastTokens]).size;
    const jaccard = unionSize > 0 ? shared.length / unionSize : 0;

    if (shared.length >= 2 && jaccard >= 0.12) {
      matches.push({
        score: jaccard,
        ref: {
          id: row.id,
          fileName: row.file_name,
          createdAt: row.created_at,
          similarityNote: `Shared terms (${Math.round(jaccard * 100)}% match): ${shared.slice(0, 5).join(', ')}`,
        },
      });
    }
  }

  return matches
    .sort((a, b) => b.score - a.score)
    .slice(0, 4)
    .map((m) => m.ref);
}

/**
 * Updates investigation workflow status (open / investigating / resolved) scoped to ownerId.
 */
export function updateInvestigationStatus(
  id: string,
  ownerId: string,
  status: InvestigationStatus
): InvestigationRecord | null {
  const existing = getInvestigationById(id, ownerId);
  if (!existing) return null;

  const updated: InvestigationRecord = { ...existing, status };
  const db = getDb();
  const stmt = db.prepare(
    `UPDATE investigations SET status = ?, payload_json = ? WHERE id = ? AND owner_id = ?`
  );
  const { stored, compactedFromCount } = compactEntriesForStorage(updated.logEntries);
  const compact: InvestigationRecord = {
    ...updated,
    summary: {
      ...updated.summary,
      storedEntryCount: stored.length,
      compactedFromCount: compactedFromCount > 0 ? compactedFromCount : undefined,
    },
    logEntries: stored,
    chatMessages: [],
  };
  stmt.run(status, JSON.stringify(compact), id, ownerId);
  return updated;
}

/**
 * Appends a chat message for an existing investigation owned by ownerId.
 */
export function saveChatMessage(
  investigationId: string,
  ownerId: string,
  msg: ChatMessage
): boolean {
  const db = getDb();
  const ownership = db
    .prepare(`SELECT 1 FROM investigations WHERE id = ? AND owner_id = ?`)
    .get(investigationId, ownerId);
  if (!ownership) return false;

  const meta: StoredChatMeta = {
    answerable: msg.answerable,
    missingEvidence: msg.missingEvidence,
    evidenceSnippets: msg.evidenceSnippets,
    suggestedFollowUps: msg.suggestedFollowUps,
    relatedInvestigations: msg.relatedInvestigations,
  };

  const stmt = db.prepare(`
    INSERT INTO chat_messages (
      id, investigation_id, role, content, citations_json, mode, meta_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  stmt.run(
    msg.id,
    investigationId,
    msg.role,
    msg.content,
    JSON.stringify(msg.citations ?? []),
    msg.mode ?? null,
    JSON.stringify(meta),
    msg.createdAt
  );
  return true;
}

/**
 * Clears conversation history inside a single investigation owned by ownerId.
 */
export function clearChatMessages(investigationId: string, ownerId: string): boolean {
  const db = getDb();
  const ownership = db
    .prepare(`SELECT 1 FROM investigations WHERE id = ? AND owner_id = ?`)
    .get(investigationId, ownerId);
  if (!ownership) return false;

  db.prepare(`DELETE FROM chat_messages WHERE investigation_id = ?`).run(investigationId);
  return true;
}

/**
 * Updates the root cause report on an existing investigation owned by ownerId.
 */
export function updateInvestigationReport(record: InvestigationRecord, ownerId: string): void {
  saveInvestigation(record, ownerId);
}

/**
 * Deletes an investigation by ID scoped strictly to ownerId.
 */
export function deleteInvestigation(id: string, ownerId: string): boolean {
  const db = getDb();
  const stmt = db.prepare(`DELETE FROM investigations WHERE id = ? AND owner_id = ?`);
  const res = stmt.run(id, ownerId);
  return Number(res.changes ?? 0) > 0;
}
