import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  ChatMessage,
  IncidentCategory,
  IncidentKnowledge,
  InvestigationListItem,
  InvestigationRecord,
  InvestigationStatus,
  MatchVerdict,
  ParsedLogEntry,
  RelatedInvestigationRef,
} from '../../src/types/logsense.ts';
import {
  categorizeIncident,
  extractFingerprintSource,
  type IncidentFingerprintSource,
  type StoredMatchVerification,
} from './incidentIntelligence.ts';
import { redactText } from './secretRedactor.ts';
import type {
  IngestApiKeyPublic,
  IntegrationProviderId,
  IntegrationStatus,
  StoredIntegrationRow,
} from './integrations/types.ts';

const MAX_STORED_ENTRIES = 5000;
const RECORD_CACHE_MAX = 16;
const recordCache = new Map<string, InvestigationRecord>();

function cacheKey(ownerId: string, orgId: string, id: string): string {
  return `${ownerId}::${orgId}::${id}`;
}

function setCachedRecord(ownerId: string, orgId: string, record: InvestigationRecord): void {
  const key = cacheKey(ownerId, orgId, record.id);
  if (recordCache.has(key)) recordCache.delete(key);
  recordCache.set(key, record);
  if (recordCache.size > RECORD_CACHE_MAX) {
    const oldest = recordCache.keys().next().value;
    if (oldest !== undefined) recordCache.delete(oldest);
  }
}

function invalidateCachedRecord(id: string): void {
  const suffix = `::${id}`;
  for (const key of Array.from(recordCache.keys())) {
    if (key.endsWith(suffix)) recordCache.delete(key);
  }
}

function clearCachedRecordsForScope(ownerId: string, orgId: string): void {
  const prefix = `${ownerId}::${orgId}::`;
  for (const key of Array.from(recordCache.keys())) {
    if (key.startsWith(prefix)) recordCache.delete(key);
  }
}

function cloneRecord(rec: InvestigationRecord): InvestigationRecord {
  return structuredClone(rec);
}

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
      fs.mkdirSync(primary, { recursive: true, mode: 0o700 });
    }
    try {
      fs.chmodSync(primary, 0o700);
    } catch {
      // Ignore chmod failures on filesystems that do not support POSIX modes
    }
    fs.accessSync(primary, fs.constants.W_OK);
    return primary;
  } catch {
    const fallback = path.join('/tmp', 'logsense-data');
    if (!fs.existsSync(fallback)) {
      fs.mkdirSync(fallback, { recursive: true, mode: 0o700 });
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
  try {
    fs.chmodSync(dbPath, 0o600);
  } catch {
    // Ignore chmod failures on filesystems that do not support POSIX modes
  }
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA secure_delete = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec('PRAGMA synchronous = NORMAL;');
  db.exec('PRAGMA temp_store = MEMORY;');
  db.exec('PRAGMA cache_size = -64000;');
  db.exec('PRAGMA mmap_size = 0;');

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
  const hasCol = (name: string) => cols.some((c) => c.name === name);
  if (!hasCol('status')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN status TEXT NOT NULL DEFAULT 'investigating';`);
  }
  if (!hasCol('owner_id')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'legacy';`);
  }
  if (!hasCol('org_id')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN org_id TEXT NOT NULL DEFAULT '';`);
    db.exec(`UPDATE investigations SET org_id = owner_id WHERE org_id = '';`);
  }
  if (!hasCol('category')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN category TEXT NOT NULL DEFAULT 'Uncategorized';`);
  }
  if (!hasCol('verified_root_cause')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN verified_root_cause TEXT;`);
  }
  if (!hasCol('verified_by')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN verified_by TEXT;`);
  }
  if (!hasCol('verified_at')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN verified_at TEXT;`);
  }
  if (!hasCol('approved_resolution')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN approved_resolution TEXT;`);
  }
  if (!hasCol('resolution_approved_by')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN resolution_approved_by TEXT;`);
  }
  if (!hasCol('resolution_approved_at')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN resolution_approved_at TEXT;`);
  }
  if (!hasCol('resolved_at')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN resolved_at TEXT;`);
  }
  if (!hasCol('services_json')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN services_json TEXT;`);
  }
  if (!hasCol('fingerprint_json')) {
    db.exec(`ALTER TABLE investigations ADD COLUMN fingerprint_json TEXT;`);
  }

  // One-time backfill of lightweight list/fingerprint columns for legacy rows
  const legacyRows = db
    .prepare(
      `SELECT id, status, category, verified_root_cause, approved_resolution, resolved_at, payload_json
       FROM investigations
       WHERE services_json IS NULL OR fingerprint_json IS NULL
       LIMIT 200`
    )
    .all() as Array<{
    id: string;
    status: InvestigationStatus | null;
    category: IncidentCategory | null;
    verified_root_cause: string | null;
    approved_resolution: string | null;
    resolved_at: string | null;
    payload_json: string;
  }>;
  if (legacyRows.length > 0) {
    const backfillStmt = db.prepare(
      `UPDATE investigations SET services_json = ?, fingerprint_json = ? WHERE id = ?`
    );
    for (const row of legacyRows) {
      try {
        const rec = JSON.parse(row.payload_json) as InvestigationRecord;
        rec.status = row.status ?? rec.status ?? 'investigating';
        const services = (rec.summary?.services ?? [])
          .map((s) => s.name)
          .filter((s) => s && s !== 'unknown')
          .slice(0, 8);
        const fp = extractFingerprintSource(rec, {
          category:
            row.category && row.category !== 'Uncategorized' ? row.category : undefined,
          verifiedRootCause: row.verified_root_cause ?? null,
          approvedResolution: row.approved_resolution ?? null,
          resolvedAt: row.resolved_at ?? null,
        });
        backfillStmt.run(JSON.stringify(services), JSON.stringify(fp), row.id);
      } catch {
        backfillStmt.run('[]', '{}', row.id);
      }
    }
  }

  db.exec(`
    CREATE TABLE IF NOT EXISTS incident_match_verifications (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      org_id TEXT NOT NULL,
      source_investigation_id TEXT NOT NULL,
      target_investigation_id TEXT NOT NULL,
      verdict TEXT NOT NULL,
      note TEXT,
      verified_by TEXT,
      verified_at TEXT NOT NULL,
      UNIQUE(owner_id, org_id, source_investigation_id, target_investigation_id),
      FOREIGN KEY (source_investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
      FOREIGN KEY (target_investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS integrations (
      owner_id TEXT NOT NULL,
      org_id TEXT NOT NULL,
      provider_id TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'not_configured',
      config_json TEXT NOT NULL DEFAULT '{}',
      credentials_enc TEXT,
      credential_hint TEXT,
      permissions_json TEXT NOT NULL DEFAULT '{}',
      last_tested_at TEXT,
      last_sync_at TEXT,
      last_error TEXT,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (owner_id, org_id, provider_id)
    );

    CREATE TABLE IF NOT EXISTS ingest_api_keys (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      org_id TEXT NOT NULL,
      name TEXT NOT NULL,
      key_prefix TEXT NOT NULL,
      key_hash TEXT NOT NULL UNIQUE,
      scopes_json TEXT NOT NULL DEFAULT '["logs:ingest"]',
      last_used_at TEXT,
      created_at TEXT NOT NULL,
      revoked_at TEXT
    );

    CREATE TABLE IF NOT EXISTS ingested_events (
      owner_id TEXT NOT NULL,
      org_id TEXT NOT NULL,
      provider_id TEXT NOT NULL,
      external_id TEXT,
      content_hash TEXT NOT NULL,
      investigation_id TEXT,
      source_name TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (owner_id, org_id, provider_id, content_hash)
    );

    CREATE INDEX IF NOT EXISTS idx_ingest_keys_owner
      ON ingest_api_keys(owner_id, org_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_ingested_events_owner_created
      ON ingested_events(owner_id, org_id, created_at DESC);

    CREATE INDEX IF NOT EXISTS idx_investigations_owner_created
      ON investigations(owner_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_investigations_owner_org_created
      ON investigations(owner_id, org_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_investigations_owner_org_category
      ON investigations(owner_id, org_id, category);
    CREATE INDEX IF NOT EXISTS idx_match_verifications_owner_org
      ON incident_match_verifications(owner_id, org_id, source_investigation_id);
  `);

  const chatCols = db.prepare(`PRAGMA table_info(chat_messages)`).all() as Array<{ name: string }>;
  if (!chatCols.some((c) => c.name === 'meta_json')) {
    db.exec(`ALTER TABLE chat_messages ADD COLUMN meta_json TEXT;`);
  }

  dbInstance = db;
  return db;
}

/**
 * Checks SQLite connectivity and reports lightweight operational statistics.
 */
export function checkDatabaseHealth(): {
  ok: boolean;
  latencyMs: number;
  investigationCount?: number;
  cacheEntries: number;
  error?: string;
} {
  const started = performance.now();
  try {
    const db = getDb();
    db.prepare('SELECT 1 AS ok').get();
    const row = db.prepare('SELECT COUNT(*) AS c FROM investigations').get() as { c: number };
    return {
      ok: true,
      latencyMs: Number((performance.now() - started).toFixed(2)),
      investigationCount: Number(row?.c ?? 0),
      cacheEntries: recordCache.size,
    };
  } catch (err) {
    return {
      ok: false,
      latencyMs: Number((performance.now() - started).toFixed(2)),
      cacheEntries: recordCache.size,
      error: err instanceof Error ? err.message : 'Database check failed',
    };
  }
}

export function closeDatabase(): void {
  recordCache.clear();
  if (dbInstance) {
    try {
      dbInstance.close();
    } catch {
      // ignore
    }
    dbInstance = null;
  }
}

/**
 * Persists a completed investigation record into SQLite scoped strictly to (ownerId, orgId).
 */
export function saveInvestigation(
  record: InvestigationRecord,
  ownerId: string,
  orgId: string = ownerId
): void {
  const db = getDb();
  const category: IncidentCategory = record.category ?? categorizeIncident(record);
  const resolvedAt =
    record.knowledge?.resolvedAt ?? (record.status === 'resolved' ? record.createdAt : null);

  const { stored, compactedFromCount } = compactEntriesForStorage(record.logEntries);
  const compactRecord: InvestigationRecord = {
    ...record,
    status: record.status ?? 'investigating',
    category,
    knowledge: {
      category,
      verifiedRootCause: record.knowledge?.verifiedRootCause ?? null,
      verifiedBy: record.knowledge?.verifiedBy ?? null,
      verifiedAt: record.knowledge?.verifiedAt ?? null,
      approvedResolution: record.knowledge?.approvedResolution ?? null,
      resolutionApprovedBy: record.knowledge?.resolutionApprovedBy ?? null,
      resolutionApprovedAt: record.knowledge?.resolutionApprovedAt ?? null,
      resolvedAt,
    },
    similarIncidents: undefined,
    reconstructedTimeline: undefined,
    serviceDependencyMap: undefined,
    summary: {
      ...record.summary,
      storedEntryCount: stored.length,
      compactedFromCount: compactedFromCount > 0 ? compactedFromCount : undefined,
    },
    logEntries: stored,
    chatMessages: [],
  };

  const services = (record.summary?.services ?? [])
    .map((s) => s.name)
    .filter((s) => s && s !== 'unknown')
    .slice(0, 8);
  const fingerprint = extractFingerprintSource(compactRecord, {
    category,
    verifiedRootCause: compactRecord.knowledge?.verifiedRootCause ?? null,
    approvedResolution: compactRecord.knowledge?.approvedResolution ?? null,
    resolvedAt,
  });

  const stmt = db.prepare(`
    INSERT INTO investigations (
      id, owner_id, org_id, file_name, file_format, file_size_bytes, status, created_at,
      total_entries, error_count, critical_count, warning_count,
      analysis_mode, probable_root_cause, confidence_level,
      category, verified_root_cause, verified_by, verified_at,
      approved_resolution, resolution_approved_by, resolution_approved_at, resolved_at,
      services_json, fingerprint_json, payload_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
      category = excluded.category,
      verified_root_cause = COALESCE(excluded.verified_root_cause, investigations.verified_root_cause),
      verified_by = COALESCE(excluded.verified_by, investigations.verified_by),
      verified_at = COALESCE(excluded.verified_at, investigations.verified_at),
      approved_resolution = COALESCE(excluded.approved_resolution, investigations.approved_resolution),
      resolution_approved_by = COALESCE(excluded.resolution_approved_by, investigations.resolution_approved_by),
      resolution_approved_at = COALESCE(excluded.resolution_approved_at, investigations.resolution_approved_at),
      resolved_at = COALESCE(excluded.resolved_at, investigations.resolved_at),
      services_json = excluded.services_json,
      fingerprint_json = excluded.fingerprint_json,
      payload_json = excluded.payload_json
    WHERE investigations.owner_id = excluded.owner_id AND investigations.org_id = excluded.org_id
  `);

  const errorCount = record.summary.severityCounts.ERROR;
  const criticalCount =
    record.summary.severityCounts.CRITICAL + record.summary.severityCounts.FATAL;
  const warningCount = record.summary.severityCounts.WARNING;

  db.exec('BEGIN IMMEDIATE;');
  try {
    stmt.run(
      record.id,
      ownerId,
      orgId,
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
      category,
      compactRecord.knowledge?.verifiedRootCause ?? null,
      compactRecord.knowledge?.verifiedBy ?? null,
      compactRecord.knowledge?.verifiedAt ?? null,
      compactRecord.knowledge?.approvedResolution ?? null,
      compactRecord.knowledge?.resolutionApprovedBy ?? null,
      compactRecord.knowledge?.resolutionApprovedAt ?? null,
      resolvedAt,
      JSON.stringify(services),
      JSON.stringify(fingerprint),
      JSON.stringify(compactRecord)
    );
    db.exec('COMMIT;');
    invalidateCachedRecord(record.id);
  } catch (err) {
    try {
      db.exec('ROLLBACK;');
    } catch {
      // ignore rollback failure
    }
    throw err;
  }
}

/**
 * Lists saved investigations belonging strictly to (ownerId, orgId), sorted by newest first.
 */
export function listInvestigations(
  ownerId: string,
  orgId: string = ownerId
): InvestigationListItem[] {
  const db = getDb();
  const stmt = db.prepare(`
    SELECT
      id, file_name, file_format, file_size_bytes, status, created_at,
      total_entries, error_count, critical_count, warning_count,
      analysis_mode, probable_root_cause, confidence_level,
      category, verified_root_cause, approved_resolution, resolved_at, services_json
    FROM investigations
    WHERE owner_id = ? AND org_id = ?
    ORDER BY created_at DESC
    LIMIT 100
  `);

  const rows = stmt.all(ownerId, orgId) as Array<{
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
    category: IncidentCategory | null;
    verified_root_cause: string | null;
    approved_resolution: string | null;
    resolved_at: string | null;
    services_json: string | null;
  }>;

  return rows.map((r) => {
    let services: string[] = [];
    if (r.services_json) {
      try {
        const parsed = JSON.parse(r.services_json);
        if (Array.isArray(parsed)) {
          services = parsed.filter((s): s is string => typeof s === 'string').slice(0, 8);
        }
      } catch {
        services = [];
      }
    }
    return {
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
      category: r.category ?? 'Uncategorized',
      verifiedRootCause: r.verified_root_cause ?? null,
      approvedResolution: r.approved_resolution ?? null,
      resolvedAt: r.resolved_at ?? null,
      services,
    };
  });
}

interface StoredChatMeta {
  answerable?: boolean;
  missingEvidence?: string;
  evidenceSnippets?: ChatMessage['evidenceSnippets'];
  suggestedFollowUps?: string[];
  relatedInvestigations?: RelatedInvestigationRef[];
}

/**
 * Retrieves a complete investigation record and its Q&A chat history by ID and (ownerId, orgId).
 */
export function getInvestigationById(
  id: string,
  ownerId: string,
  orgId: string = ownerId
): InvestigationRecord | null {
  const key = cacheKey(ownerId, orgId, id);
  const cached = recordCache.get(key);
  if (cached) {
    // Refresh LRU position
    recordCache.delete(key);
    recordCache.set(key, cached);
    return cloneRecord(cached);
  }

  const db = getDb();
  const stmt = db.prepare(`
    SELECT
      status, category, verified_root_cause, verified_by, verified_at,
      approved_resolution, resolution_approved_by, resolution_approved_at,
      resolved_at, payload_json
    FROM investigations
    WHERE id = ? AND owner_id = ? AND org_id = ?
  `);
  const row = stmt.get(id, ownerId, orgId) as
    | {
        status: InvestigationStatus | null;
        category: IncidentCategory | null;
        verified_root_cause: string | null;
        verified_by: string | null;
        verified_at: string | null;
        approved_resolution: string | null;
        resolution_approved_by: string | null;
        resolution_approved_at: string | null;
        resolved_at: string | null;
        payload_json: string;
      }
    | undefined;
  if (!row) return null;

  const parsed = JSON.parse(row.payload_json) as InvestigationRecord;
  parsed.status = row.status ?? parsed.status ?? 'investigating';
  const category: IncidentCategory =
    row.category && row.category !== 'Uncategorized'
      ? row.category
      : parsed.category ?? categorizeIncident(parsed);
  parsed.category = category;
  parsed.knowledge = {
    category,
    verifiedRootCause: row.verified_root_cause ?? null,
    verifiedBy: row.verified_by ?? null,
    verifiedAt: row.verified_at ?? null,
    approvedResolution: row.approved_resolution ?? null,
    resolutionApprovedBy: row.resolution_approved_by ?? null,
    resolutionApprovedAt: row.resolution_approved_at ?? null,
    resolvedAt: row.resolved_at ?? null,
  };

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

  setCachedRecord(ownerId, orgId, parsed);
  return cloneRecord(parsed);
}

/**
 * Finds similar past investigations strictly within the SAME user/session (ownerId)
 * to answer "Have we seen this issue before?" without leaking across sessions.
 */
export function findSimilarInvestigations(
  ownerId: string,
  currentId: string,
  probableRootCause: string,
  clusterTemplates: string[],
  orgId: string = ownerId
): RelatedInvestigationRef[] {
  const db = getDb();
  const stmt = db.prepare(`
    SELECT id, file_name, created_at, probable_root_cause, payload_json
    FROM investigations
    WHERE owner_id = ? AND org_id = ? AND id != ?
    ORDER BY created_at DESC
    LIMIT 30
  `);
  const rows = stmt.all(ownerId, orgId, currentId) as Array<{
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
 * Returns lightweight fingerprint snapshots of all investigations owned by (ownerId, orgId)
 * for multi-signal similarity comparison, regression detection, and analytics.
 */
export function listIncidentFingerprints(
  ownerId: string,
  orgId: string = ownerId
): IncidentFingerprintSource[] {
  const db = getDb();
  const rows = db
    .prepare(`
      SELECT
        id, status, category, verified_root_cause, approved_resolution, resolved_at, fingerprint_json
      FROM investigations
      WHERE owner_id = ? AND org_id = ?
      ORDER BY created_at DESC
      LIMIT 150
    `)
    .all(ownerId, orgId) as Array<{
    id: string;
    status: InvestigationStatus | null;
    category: IncidentCategory | null;
    verified_root_cause: string | null;
    approved_resolution: string | null;
    resolved_at: string | null;
    fingerprint_json: string | null;
  }>;

  const out: IncidentFingerprintSource[] = [];
  for (const row of rows) {
    if (!row.fingerprint_json) continue;
    try {
      const fp = JSON.parse(row.fingerprint_json) as IncidentFingerprintSource;
      if (!fp || !fp.id) continue;
      fp.status = row.status ?? fp.status ?? 'investigating';
      if (row.category && row.category !== 'Uncategorized') {
        fp.category = row.category;
      }
      fp.verifiedRootCause = row.verified_root_cause ?? null;
      fp.approvedResolution = row.approved_resolution ?? null;
      fp.resolvedAt = row.resolved_at ?? null;
      out.push(fp);
    } catch {
      // Skip unreadable snapshot
    }
  }
  return out;
}

/**
 * Persists an engineer verification verdict ('confirmed' | 'related' | 'rejected')
 * between two investigations that MUST both belong to (ownerId, orgId).
 */
export function saveMatchVerification(params: {
  ownerId: string;
  orgId?: string;
  sourceInvestigationId: string;
  targetInvestigationId: string;
  verdict: MatchVerdict;
  note?: string | null;
  verifiedBy?: string | null;
}): StoredMatchVerification | null {
  const { ownerId, sourceInvestigationId, targetInvestigationId, verdict } = params;
  const orgId = params.orgId ?? ownerId;
  if (sourceInvestigationId === targetInvestigationId) return null;

  const db = getDb();
  const countRow = db
    .prepare(
      `SELECT COUNT(*) AS c FROM investigations WHERE owner_id = ? AND org_id = ? AND id IN (?, ?)`
    )
    .get(ownerId, orgId, sourceInvestigationId, targetInvestigationId) as { c: number };
  if (Number(countRow?.c ?? 0) !== 2) return null;

  const verifiedAt = new Date().toISOString();
  const cleanNote = params.note?.trim()
    ? redactText(params.note.trim().slice(0, 600))
    : null;
  const cleanBy = params.verifiedBy?.trim()
    ? redactText(params.verifiedBy.trim().slice(0, 120))
    : null;

  if (verdict === 'unverified') {
    db.prepare(`
      DELETE FROM incident_match_verifications
      WHERE owner_id = ? AND org_id = ?
        AND (
          (source_investigation_id = ? AND target_investigation_id = ?) OR
          (source_investigation_id = ? AND target_investigation_id = ?)
        )
    `).run(ownerId, orgId, sourceInvestigationId, targetInvestigationId, targetInvestigationId, sourceInvestigationId);
    return {
      sourceInvestigationId,
      targetInvestigationId,
      verdict: 'unverified',
      note: null,
      verifiedBy: null,
      verifiedAt,
    };
  }

  const id = `${sourceInvestigationId}::${targetInvestigationId}`;
  db.prepare(`
    INSERT INTO incident_match_verifications (
      id, owner_id, org_id, source_investigation_id, target_investigation_id,
      verdict, note, verified_by, verified_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(owner_id, org_id, source_investigation_id, target_investigation_id) DO UPDATE SET
      verdict = excluded.verdict,
      note = excluded.note,
      verified_by = excluded.verified_by,
      verified_at = excluded.verified_at
  `).run(
    id,
    ownerId,
    orgId,
    sourceInvestigationId,
    targetInvestigationId,
    verdict,
    cleanNote,
    cleanBy,
    verifiedAt
  );

  return {
    sourceInvestigationId,
    targetInvestigationId,
    verdict,
    note: cleanNote,
    verifiedBy: cleanBy,
    verifiedAt,
  };
}

/**
 * Lists all engineer match verifications strictly scoped to (ownerId, orgId).
 */
export function listMatchVerifications(
  ownerId: string,
  orgId: string = ownerId
): StoredMatchVerification[] {
  const db = getDb();
  const rows = db
    .prepare(`
      SELECT
        source_investigation_id, target_investigation_id, verdict, note, verified_by, verified_at
      FROM incident_match_verifications
      WHERE owner_id = ? AND org_id = ?
      ORDER BY verified_at DESC
    `)
    .all(ownerId, orgId) as Array<{
    source_investigation_id: string;
    target_investigation_id: string;
    verdict: MatchVerdict;
    note: string | null;
    verified_by: string | null;
    verified_at: string;
  }>;

  return rows.map((r) => ({
    sourceInvestigationId: r.source_investigation_id,
    targetInvestigationId: r.target_investigation_id,
    verdict: r.verdict,
    note: r.note,
    verifiedBy: r.verified_by,
    verifiedAt: r.verified_at,
  }));
}

/**
 * Updates incident category, verified root cause, and/or approved resolution
 * scoped strictly to (ownerId, orgId).
 */
export function updateInvestigationKnowledge(
  id: string,
  ownerId: string,
  patch: {
    category?: IncidentCategory;
    verifiedRootCause?: string | null;
    verifiedBy?: string | null;
    approvedResolution?: string | null;
    resolutionApprovedBy?: string | null;
  },
  orgId: string = ownerId
): InvestigationRecord | null {
  const existing = getInvestigationById(id, ownerId, orgId);
  if (!existing) return null;

  const now = new Date().toISOString();
  const current: IncidentKnowledge = existing.knowledge ?? {
    category: existing.category ?? 'Uncategorized',
    verifiedRootCause: null,
    verifiedBy: null,
    verifiedAt: null,
    approvedResolution: null,
    resolutionApprovedBy: null,
    resolutionApprovedAt: null,
    resolvedAt: existing.status === 'resolved' ? existing.createdAt : null,
  };

  const nextCategory = patch.category ?? current.category;
  const hasRootPatch = patch.verifiedRootCause !== undefined;
  const cleanRoot = hasRootPatch
    ? patch.verifiedRootCause?.trim()
      ? redactText(patch.verifiedRootCause.trim().slice(0, 2000))
      : null
    : current.verifiedRootCause;
  const nextVerifiedBy = hasRootPatch
    ? cleanRoot
      ? (redactText(patch.verifiedBy?.trim().slice(0, 120) ?? '') || current.verifiedBy || 'Engineer')
      : null
    : current.verifiedBy;
  const nextVerifiedAt = hasRootPatch ? (cleanRoot ? now : null) : current.verifiedAt;

  const hasResPatch = patch.approvedResolution !== undefined;
  const cleanRes = hasResPatch
    ? patch.approvedResolution?.trim()
      ? redactText(patch.approvedResolution.trim().slice(0, 3000))
      : null
    : current.approvedResolution;
  const nextResBy = hasResPatch
    ? cleanRes
      ? (redactText(patch.resolutionApprovedBy?.trim().slice(0, 120) ?? '') || current.resolutionApprovedBy || 'Engineer')
      : null
    : current.resolutionApprovedBy;
  const nextResAt = hasResPatch ? (cleanRes ? now : null) : current.resolutionApprovedAt;

  const nextKnowledge: IncidentKnowledge = {
    ...current,
    category: nextCategory,
    verifiedRootCause: cleanRoot,
    verifiedBy: nextVerifiedBy,
    verifiedAt: nextVerifiedAt,
    approvedResolution: cleanRes,
    resolutionApprovedBy: nextResBy,
    resolutionApprovedAt: nextResAt,
  };

  const db = getDb();
  db.prepare(`
    UPDATE investigations SET
      category = ?,
      verified_root_cause = ?,
      verified_by = ?,
      verified_at = ?,
      approved_resolution = ?,
      resolution_approved_by = ?,
      resolution_approved_at = ?
    WHERE id = ? AND owner_id = ? AND org_id = ?
  `).run(
    nextCategory,
    cleanRoot,
    nextVerifiedBy,
    nextVerifiedAt,
    cleanRes,
    nextResBy,
    nextResAt,
    id,
    ownerId,
    orgId
  );
  invalidateCachedRecord(id);

  return {
    ...existing,
    category: nextCategory,
    knowledge: nextKnowledge,
  };
}

/**
 * Updates investigation workflow status (open / investigating / resolved) scoped to (ownerId, orgId).
 * Records resolved_at timestamp when transitioned to resolved.
 */
export function updateInvestigationStatus(
  id: string,
  ownerId: string,
  status: InvestigationStatus,
  orgId: string = ownerId
): InvestigationRecord | null {
  const existing = getInvestigationById(id, ownerId, orgId);
  if (!existing) return null;

  const resolvedAt =
    status === 'resolved'
      ? existing.knowledge?.resolvedAt ?? new Date().toISOString()
      : null;

  const updatedKnowledge: IncidentKnowledge = {
    ...(existing.knowledge ?? {
      category: existing.category ?? 'Uncategorized',
      verifiedRootCause: null,
      verifiedBy: null,
      verifiedAt: null,
      approvedResolution: null,
      resolutionApprovedBy: null,
      resolutionApprovedAt: null,
      resolvedAt: null,
    }),
    resolvedAt,
  };

  const updated: InvestigationRecord = {
    ...existing,
    status,
    knowledge: updatedKnowledge,
  };
  const db = getDb();
  const stmt = db.prepare(
    `UPDATE investigations SET status = ?, resolved_at = ?, payload_json = ? WHERE id = ? AND owner_id = ? AND org_id = ?`
  );
  const { stored, compactedFromCount } = compactEntriesForStorage(updated.logEntries);
  const compact: InvestigationRecord = {
    ...updated,
    similarIncidents: undefined,
    reconstructedTimeline: undefined,
    serviceDependencyMap: undefined,
    summary: {
      ...updated.summary,
      storedEntryCount: stored.length,
      compactedFromCount: compactedFromCount > 0 ? compactedFromCount : undefined,
    },
    logEntries: stored,
    chatMessages: [],
  };
  stmt.run(status, resolvedAt, JSON.stringify(compact), id, ownerId, orgId);
  invalidateCachedRecord(id);
  return updated;
}

/**
 * Appends a chat message for an existing investigation owned by (ownerId, orgId).
 */
export function saveChatMessage(
  investigationId: string,
  ownerId: string,
  msg: ChatMessage,
  orgId: string = ownerId
): boolean {
  const db = getDb();
  const ownership = db
    .prepare(`SELECT 1 FROM investigations WHERE id = ? AND owner_id = ? AND org_id = ?`)
    .get(investigationId, ownerId, orgId);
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
  invalidateCachedRecord(investigationId);
  return true;
}

/**
 * Clears conversation history inside a single investigation owned by (ownerId, orgId).
 */
export function clearChatMessages(
  investigationId: string,
  ownerId: string,
  orgId: string = ownerId
): boolean {
  const db = getDb();
  const ownership = db
    .prepare(`SELECT 1 FROM investigations WHERE id = ? AND owner_id = ? AND org_id = ?`)
    .get(investigationId, ownerId, orgId);
  if (!ownership) return false;

  db.prepare(`DELETE FROM chat_messages WHERE investigation_id = ?`).run(investigationId);
  invalidateCachedRecord(investigationId);
  return true;
}

/**
 * Updates the root cause report on an existing investigation owned by (ownerId, orgId).
 */
export function updateInvestigationReport(
  record: InvestigationRecord,
  ownerId: string,
  orgId: string = ownerId
): void {
  saveInvestigation(record, ownerId, orgId);
}

/**
 * Deletes an investigation by ID scoped strictly to (ownerId, orgId).
 */
export function deleteInvestigation(
  id: string,
  ownerId: string,
  orgId: string = ownerId
): boolean {
  const db = getDb();
  const stmt = db.prepare(
    `DELETE FROM investigations WHERE id = ? AND owner_id = ? AND org_id = ?`
  );
  const res = stmt.run(id, ownerId, orgId);
  invalidateCachedRecord(id);
  return Number(res.changes ?? 0) > 0;
}

/**
 * Deletes all investigations (and cascaded chat messages & verifications)
 * strictly within (ownerId, orgId).
 */
export function deleteAllInvestigations(
  ownerId: string,
  orgId: string = ownerId
): number {
  const db = getDb();
  const res = db
    .prepare(`DELETE FROM investigations WHERE owner_id = ? AND org_id = ?`)
    .run(ownerId, orgId);
  clearCachedRecordsForScope(ownerId, orgId);
  return Number(res.changes ?? 0);
}

/**
 * Purges expired investigations older than maxAgeDays across the database
 * to enforce configurable data retention policies.
 */
export function purgeExpiredInvestigations(maxAgeDays: number): number {
  if (!Number.isFinite(maxAgeDays) || maxAgeDays <= 0) return 0;
  const db = getDb();
  const cutoffIso = new Date(Date.now() - maxAgeDays * 86_400_000).toISOString();
  const res = db
    .prepare(`DELETE FROM investigations WHERE created_at < ?`)
    .run(cutoffIso);
  if (Number(res.changes ?? 0) > 0) recordCache.clear();
  return Number(res.changes ?? 0);
}

// ---------------------------------------------------------------------------
// Infrastructure Integrations (strictly isolated by owner_id + org_id)
// ---------------------------------------------------------------------------

export function getStoredIntegration(
  ownerId: string,
  orgId: string,
  providerId: IntegrationProviderId
): StoredIntegrationRow | null {
  const db = getDb();
  const row = db
    .prepare(
      `SELECT owner_id, org_id, provider_id, enabled, status, config_json,
              credentials_enc, credential_hint, permissions_json,
              last_tested_at, last_sync_at, last_error, updated_at
       FROM integrations
       WHERE owner_id = ? AND org_id = ? AND provider_id = ?`
    )
    .get(ownerId, orgId, providerId) as StoredIntegrationRow | undefined;
  return row ?? null;
}

export function listStoredIntegrations(
  ownerId: string,
  orgId: string
): StoredIntegrationRow[] {
  const db = getDb();
  return db
    .prepare(
      `SELECT owner_id, org_id, provider_id, enabled, status, config_json,
              credentials_enc, credential_hint, permissions_json,
              last_tested_at, last_sync_at, last_error, updated_at
       FROM integrations
       WHERE owner_id = ? AND org_id = ?`
    )
    .all(ownerId, orgId) as unknown as StoredIntegrationRow[];
}

export function upsertStoredIntegration(params: {
  ownerId: string;
  orgId: string;
  providerId: IntegrationProviderId;
  enabled: boolean;
  status: IntegrationStatus;
  config: Record<string, string>;
  credentialsEnc: string | null;
  credentialHint: string | null;
  permissions: Record<string, boolean>;
  lastTestedAt?: string | null;
  lastSyncAt?: string | null;
  lastError?: string | null;
}): StoredIntegrationRow {
  const db = getDb();
  const now = new Date().toISOString();
  const existing = getStoredIntegration(params.ownerId, params.orgId, params.providerId);
  const lastTestedAt =
    params.lastTestedAt !== undefined ? params.lastTestedAt : existing?.last_tested_at ?? null;
  const lastSyncAt =
    params.lastSyncAt !== undefined ? params.lastSyncAt : existing?.last_sync_at ?? null;
  const lastError =
    params.lastError !== undefined ? params.lastError : existing?.last_error ?? null;

  db.prepare(
    `INSERT INTO integrations (
       owner_id, org_id, provider_id, enabled, status, config_json,
       credentials_enc, credential_hint, permissions_json,
       last_tested_at, last_sync_at, last_error, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(owner_id, org_id, provider_id) DO UPDATE SET
       enabled = excluded.enabled,
       status = excluded.status,
       config_json = excluded.config_json,
       credentials_enc = excluded.credentials_enc,
       credential_hint = excluded.credential_hint,
       permissions_json = excluded.permissions_json,
       last_tested_at = excluded.last_tested_at,
       last_sync_at = excluded.last_sync_at,
       last_error = excluded.last_error,
       updated_at = excluded.updated_at`
  ).run(
    params.ownerId,
    params.orgId,
    params.providerId,
    params.enabled ? 1 : 0,
    params.status,
    JSON.stringify(params.config),
    params.credentialsEnc,
    params.credentialHint,
    JSON.stringify(params.permissions),
    lastTestedAt,
    lastSyncAt,
    lastError ? redactText(lastError).slice(0, 400) : null,
    now
  );

  return getStoredIntegration(params.ownerId, params.orgId, params.providerId)!;
}

export function deleteStoredIntegration(
  ownerId: string,
  orgId: string,
  providerId: IntegrationProviderId
): boolean {
  const db = getDb();
  const res = db
    .prepare(
      `DELETE FROM integrations WHERE owner_id = ? AND org_id = ? AND provider_id = ?`
    )
    .run(ownerId, orgId, providerId);
  return Number(res.changes ?? 0) > 0;
}

export function listGithubWebhookIntegrations(): StoredIntegrationRow[] {
  const db = getDb();
  return db
    .prepare(
      `SELECT owner_id, org_id, provider_id, enabled, status, config_json,
              credentials_enc, credential_hint, permissions_json,
              last_tested_at, last_sync_at, last_error, updated_at
       FROM integrations
       WHERE provider_id = 'github' AND enabled = 1`
    )
    .all() as unknown as StoredIntegrationRow[];
}

export function createIngestApiKeyRecord(params: {
  id: string;
  ownerId: string;
  orgId: string;
  name: string;
  keyPrefix: string;
  keyHash: string;
  scopes: string[];
}): IngestApiKeyPublic {
  const db = getDb();
  const createdAt = new Date().toISOString();
  const safeName = redactText(params.name).trim().slice(0, 80) || 'Ingestion key';
  db.prepare(
    `INSERT INTO ingest_api_keys (
       id, owner_id, org_id, name, key_prefix, key_hash, scopes_json, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    params.id,
    params.ownerId,
    params.orgId,
    safeName,
    params.keyPrefix,
    params.keyHash,
    JSON.stringify(params.scopes),
    createdAt
  );
  return {
    id: params.id,
    name: safeName,
    keyPrefix: params.keyPrefix,
    scopes: params.scopes,
    lastUsedAt: null,
    createdAt,
    revokedAt: null,
  };
}

export function listIngestApiKeys(ownerId: string, orgId: string): IngestApiKeyPublic[] {
  const db = getDb();
  const rows = db
    .prepare(
      `SELECT id, name, key_prefix, scopes_json, last_used_at, created_at, revoked_at
       FROM ingest_api_keys
       WHERE owner_id = ? AND org_id = ?
       ORDER BY created_at DESC`
    )
    .all(ownerId, orgId) as Array<{
    id: string;
    name: string;
    key_prefix: string;
    scopes_json: string;
    last_used_at: string | null;
    created_at: string;
    revoked_at: string | null;
  }>;
  return rows.map((r) => {
    let scopes: string[] = ['logs:ingest'];
    try {
      const parsed = JSON.parse(r.scopes_json) as unknown;
      if (Array.isArray(parsed)) scopes = parsed.map(String);
    } catch {
      // keep default
    }
    return {
      id: r.id,
      name: r.name,
      keyPrefix: r.key_prefix,
      scopes,
      lastUsedAt: r.last_used_at,
      createdAt: r.created_at,
      revokedAt: r.revoked_at,
    };
  });
}

export function revokeIngestApiKey(
  id: string,
  ownerId: string,
  orgId: string
): boolean {
  const db = getDb();
  const res = db
    .prepare(
      `UPDATE ingest_api_keys
       SET revoked_at = ?
       WHERE id = ? AND owner_id = ? AND org_id = ? AND revoked_at IS NULL`
    )
    .run(new Date().toISOString(), id, ownerId, orgId);
  return Number(res.changes ?? 0) > 0;
}

export function findActiveIngestApiKeyByHash(keyHash: string): {
  id: string;
  ownerId: string;
  orgId: string;
  scopes: string[];
} | null {
  const db = getDb();
  const row = db
    .prepare(
      `SELECT id, owner_id, org_id, scopes_json
       FROM ingest_api_keys
       WHERE key_hash = ? AND revoked_at IS NULL`
    )
    .get(keyHash) as
    | { id: string; owner_id: string; org_id: string; scopes_json: string }
    | undefined;
  if (!row) return null;
  db.prepare(`UPDATE ingest_api_keys SET last_used_at = ? WHERE id = ?`).run(
    new Date().toISOString(),
    row.id
  );
  let scopes: string[] = ['logs:ingest'];
  try {
    const parsed = JSON.parse(row.scopes_json) as unknown;
    if (Array.isArray(parsed)) scopes = parsed.map(String);
  } catch {
    // keep default
  }
  return { id: row.id, ownerId: row.owner_id, orgId: row.org_id, scopes };
}

export function findIngestedEvent(
  ownerId: string,
  orgId: string,
  providerId: IntegrationProviderId,
  contentHash: string
): { investigationId: string | null; sourceName: string; createdAt: string } | null {
  const db = getDb();
  const row = db
    .prepare(
      `SELECT investigation_id, source_name, created_at
       FROM ingested_events
       WHERE owner_id = ? AND org_id = ? AND provider_id = ? AND content_hash = ?`
    )
    .get(ownerId, orgId, providerId, contentHash) as
    | { investigation_id: string | null; source_name: string; created_at: string }
    | undefined;
  if (!row) return null;
  return {
    investigationId: row.investigation_id,
    sourceName: row.source_name,
    createdAt: row.created_at,
  };
}

export function recordIngestedEvent(params: {
  ownerId: string;
  orgId: string;
  providerId: IntegrationProviderId;
  externalId?: string | null;
  contentHash: string;
  investigationId?: string | null;
  sourceName: string;
}): boolean {
  const db = getDb();
  const res = db
    .prepare(
      `INSERT OR IGNORE INTO ingested_events (
         owner_id, org_id, provider_id, external_id, content_hash, investigation_id, source_name, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      params.ownerId,
      params.orgId,
      params.providerId,
      params.externalId ?? null,
      params.contentHash,
      params.investigationId ?? null,
      params.sourceName,
      new Date().toISOString()
    );
  return Number(res.changes ?? 0) > 0;
}

export function updateIngestedEventInvestigation(params: {
  ownerId: string;
  orgId: string;
  providerId: IntegrationProviderId;
  contentHash: string;
  investigationId: string;
}): void {
  const db = getDb();
  db.prepare(
    `UPDATE ingested_events
     SET investigation_id = ?
     WHERE owner_id = ? AND org_id = ? AND provider_id = ? AND content_hash = ?`
  ).run(
    params.investigationId,
    params.ownerId,
    params.orgId,
    params.providerId,
    params.contentHash
  );
}

export function countIngestedEvents(
  ownerId: string,
  orgId: string,
  providerId?: IntegrationProviderId
): number {
  const db = getDb();
  if (providerId) {
    const row = db
      .prepare(
        `SELECT COUNT(*) AS c FROM ingested_events
         WHERE owner_id = ? AND org_id = ? AND provider_id = ?`
      )
      .get(ownerId, orgId, providerId) as { c: number };
    return Number(row?.c ?? 0);
  }
  const row = db
    .prepare(
      `SELECT COUNT(*) AS c FROM ingested_events WHERE owner_id = ? AND org_id = ?`
    )
    .get(ownerId, orgId) as { c: number };
  return Number(row?.c ?? 0);
}

