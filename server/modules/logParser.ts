import { StringDecoder } from 'node:string_decoder';
import type {
  FormatDetectionResult,
  LogFormatType,
  LogLevel,
  ParsedLogEntry,
} from '../../src/types/logsense.ts';

export interface ParseResult {
  entries: ParsedLogEntry[];
  totalRawLines: number;
  malformedLineCount: number;
  truncatedLineCount: number;
  isTruncated: boolean;
  detectedFormat: LogFormatType;
  formatDetection: FormatDetectionResult;
}

export interface ParseOptions {
  maxLines?: number;
  onChunk?: (info: { linesProcessed: number; entriesParsed: number }) => void;
}

export const DEFAULT_MAX_LINES = 150000;
export const MAX_LINE_LENGTH = 65536;

const FORMAT_LABELS: Record<LogFormatType, string> = {
  'json-lines': 'JSON Lines (NDJSON)',
  'json-array': 'Structured JSON Array',
  'json-object': 'Structured JSON Object',
  csv: 'CSV Telemetry',
  logfmt: 'Logfmt (Key=Value)',
  syslog: 'Syslog (RFC 3164/5424)',
  clf: 'Web Access Log (CLF)',
  mixed: 'Mixed Log Formats',
  log: 'Application Text Log',
  txt: 'Plain Text Log',
};

const EXPLICIT_LEVEL_TOKENS = new Set([
  'TRACE',
  'DEBUG',
  'DBG',
  'VERBOSE',
  'INFO',
  'INF',
  'INFORMATION',
  'NOTICE',
  'WARN',
  'WARNING',
  'WRN',
  'ERR',
  'ERROR',
  'SEVERE',
  'EXCEPTION',
  'CRIT',
  'CRITICAL',
  'FATAL',
  'EMERG',
  'EMERGENCY',
  'ALERT',
  'PANIC',
]);

const JSON_WRAPPER_KEYS = ['logs', 'entries', 'records', 'events', 'items', 'data', 'messages', 'results'];

const METADATA_CANDIDATE_KEYS = [
  'status',
  'statusCode',
  'status_code',
  'method',
  'path',
  'url',
  'route',
  'host',
  'hostname',
  'pod',
  'container',
  'pid',
  'env',
  'environment',
  'version',
  'duration',
  'durationMs',
  'duration_ms',
  'latency',
  'latency_ms',
  'region',
  'worker',
  'thread',
  'module',
  'logger',
  'code',
];

/**
 * Normalizes raw severity tokens (text or numeric Pino/Bunyan/Syslog levels)
 * into canonical LogSense severity levels without fabricating missing severity.
 */
export function normalizeLogLevelDetailed(
  rawLevel: string | number | undefined | null,
  message = ''
): { level: LogLevel; source: 'explicit' | 'inferred' | 'missing' } {
  // Numeric level mapping (Pino / Bunyan: 10=trace, 20=debug, 30=info, 40=warn, 50=error, 60=fatal)
  if (typeof rawLevel === 'number' && Number.isFinite(rawLevel)) {
    if (rawLevel >= 60) return { level: 'FATAL', source: 'explicit' };
    if (rawLevel >= 50) return { level: 'ERROR', source: 'explicit' };
    if (rawLevel >= 40) return { level: 'WARNING', source: 'explicit' };
    if (rawLevel >= 30) return { level: 'INFO', source: 'explicit' };
    if (rawLevel >= 10) return { level: 'DEBUG', source: 'explicit' };
    // Syslog 0..7
    if (rawLevel >= 0 && rawLevel <= 1) return { level: 'FATAL', source: 'explicit' };
    if (rawLevel === 2) return { level: 'CRITICAL', source: 'explicit' };
    if (rawLevel === 3) return { level: 'ERROR', source: 'explicit' };
    if (rawLevel === 4) return { level: 'WARNING', source: 'explicit' };
    if (rawLevel === 5 || rawLevel === 6) return { level: 'INFO', source: 'explicit' };
    if (rawLevel === 7) return { level: 'DEBUG', source: 'explicit' };
  }

  const rawStr = rawLevel !== undefined && rawLevel !== null ? String(rawLevel).trim() : '';
  if (rawStr && /^\d{1,2}$/.test(rawStr)) {
    return normalizeLogLevelDetailed(Number(rawStr), message);
  }

  const token = rawStr.toUpperCase();
  if (token === 'INFO' || token === 'INF' || token === 'INFORMATION' || token === 'NOTICE') {
    return { level: 'INFO', source: 'explicit' };
  }
  if (token === 'DEBUG' || token === 'DBG' || token === 'TRACE' || token === 'VERBOSE') {
    return { level: 'DEBUG', source: 'explicit' };
  }
  if (token === 'WARN' || token === 'WARNING' || token === 'WRN') {
    return { level: 'WARNING', source: 'explicit' };
  }
  if (token === 'ERR' || token === 'ERROR' || token === 'SEVERE' || token === 'EXCEPTION') {
    return { level: 'ERROR', source: 'explicit' };
  }
  if (token === 'CRIT' || token === 'CRITICAL') {
    return { level: 'CRITICAL', source: 'explicit' };
  }
  if (
    token === 'FATAL' ||
    token === 'EMERG' ||
    token === 'EMERGENCY' ||
    token === 'ALERT' ||
    token === 'PANIC'
  ) {
    return { level: 'FATAL', source: 'explicit' };
  }

  // Infer severity strictly from unmistakable diagnostic keywords in the message
  const upperMsg = message.toUpperCase();
  if (
    /\b(FATAL|PANIC|SEGFAULT|KERNEL PANIC|OOMKILLER|OOM-KILL|OUT OF MEMORY KILL|EXIT 137)\b/.test(
      upperMsg
    )
  ) {
    return { level: 'FATAL', source: 'inferred' };
  }
  if (/\b(CRITICAL|CRIT|UNRECOVERABLE|SERVICE DOWN|SYSTEM HALTED|OUTAGE|CIRCUIT BREAKER TRIPPED)\b/.test(upperMsg)) {
    return { level: 'CRITICAL', source: 'inferred' };
  }
  if (
    /\b(EXCEPTION|FAILED|FAILURE|TIMEOUT|TIMED OUT|ECONNREFUSED|ECONNRESET|ENOTFOUND|EHOSTUNREACH|CRASHED|CRASHLOOPBACKOFF|DEADLOCK|ERROR|500 INTERNAL|502 BAD GATEWAY|503 SERVICE|504 GATEWAY|UNHANDLED|TRACEBACK)\b/.test(
      upperMsg
    )
  ) {
    return { level: 'ERROR', source: 'inferred' };
  }
  if (
    /\b(WARN|WARNING|RETRYING|DEPRECATED|HIGH LATENCY|SLOW QUERY|THRESHOLD EXCEEDED|SATURATION|DEGRADED|FALLBACK)\b/.test(
      upperMsg
    )
  ) {
    return { level: 'WARNING', source: 'inferred' };
  }
  if (/\b(DEBUG|TRACE)\b/.test(upperMsg)) {
    return { level: 'DEBUG', source: 'inferred' };
  }

  return { level: 'UNKNOWN', source: 'missing' };
}

export function normalizeLogLevel(
  rawLevel: string | number | undefined | null,
  message = ''
): LogLevel {
  return normalizeLogLevelDetailed(rawLevel, message).level;
}

/**
 * Produces a normalized structural template of a log message by replacing
 * variable tokens (UUIDs, IPs, URLs with numeric IDs, hashes, quoted strings,
 * durations, numbers) so recurring patterns cluster reliably.
 */
export function normalizeMessageTemplate(message: string): string {
  return message
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '<UUID>')
    .replace(/\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?\b/g, '<TS>')
    .replace(/\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b/gi, '<IP>')
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b/g, '<IP>')
    .replace(/\b0x[0-9a-f]+\b/gi, '<HEX>')
    .replace(/\b[0-9a-f]{16,}\b/gi, '<HASH>')
    .replace(/"(?:\\.|[^"\\]){0,200}"|'(?:\\.|[^'\\]){0,200}'/g, '<STR>')
    .replace(/\b(trace_id|request_id|req_id|span_id|correlation_id|session_id|user_id|order_id|job_id|job)=([^\s,;]+)/gi, '$1=<ID>')
    .replace(/\/([a-zA-Z_-]+)\/\d{2,}\b/g, '/$1/<NUM>')
    .replace(/\b\d+(?:\.\d+)?(?:ns|us|ms|s|m|h|KB|MB|GB|TB|bytes|%)?\b/g, '<NUM>')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Parses common timestamp formats (ISO 8601 with ns, Unix epoch s/ms, Apache CLF,
 * Syslog RFC 3164, Log4j comma ms) without fabricating timestamps for unparseable input.
 */
function parseTimestamp(rawTs: unknown): {
  iso: string | null;
  ms: number | null;
  warning?: string;
} {
  if (rawTs === undefined || rawTs === null || rawTs === '') {
    return { iso: null, ms: null };
  }

  // Numeric Unix epoch (seconds vs milliseconds vs microseconds)
  if (typeof rawTs === 'number' && Number.isFinite(rawTs)) {
    let ms = rawTs;
    if (rawTs >= 1e14) ms = Math.floor(rawTs / 1000); // microseconds
    else if (rawTs >= 1e9 && rawTs < 1e11) ms = Math.floor(rawTs * 1000); // seconds
    else if (rawTs < 1e9) {
      return { iso: null, ms: null, warning: `Unrecognized numeric timestamp: ${rawTs}` };
    }
    const d = new Date(ms);
    if (!Number.isNaN(d.getTime())) {
      return { iso: d.toISOString(), ms: d.getTime() };
    }
    return { iso: null, ms: null, warning: `Invalid numeric timestamp: ${rawTs}` };
  }

  const rawStr = String(rawTs).trim();
  if (!rawStr) return { iso: null, ms: null };

  // Stringified Unix epoch
  if (/^\d{10}(?:\.\d+)?$/.test(rawStr)) {
    return parseTimestamp(Number(rawStr));
  }
  if (/^\d{13}$/.test(rawStr)) {
    return parseTimestamp(Number(rawStr));
  }

  // Normalize comma fractional seconds (Log4j/Python) and truncate >3 subsecond digits
  let cleaned = rawStr.replace(/(\d{2}:\d{2}:\d{2}),(\d+)/, '$1.$2');
  cleaned = cleaned.replace(/(\.\d{3})\d+/, '$1');

  // Apache/Nginx format: 21/Dec/2026:09:14:20 +0000
  const clfMatch = cleaned.match(
    /^(\d{1,2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})(?:\s*([+-]\d{4}))?$/
  );
  if (clfMatch) {
    const [, day, mon, year, time, tz] = clfMatch;
    const candidate = `${day} ${mon} ${year} ${time} ${tz ?? 'UTC'}`;
    const parsed = Date.parse(candidate);
    if (!Number.isNaN(parsed)) {
      return { iso: new Date(parsed).toISOString(), ms: parsed };
    }
  }

  // Syslog format without year: Dec 21 09:14:20
  const syslogMatch = cleaned.match(/^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})$/);
  if (syslogMatch) {
    const year = new Date().getUTCFullYear();
    const parsed = Date.parse(`${syslogMatch[1]} ${syslogMatch[2]} ${year} ${syslogMatch[3]} UTC`);
    if (!Number.isNaN(parsed)) {
      return { iso: new Date(parsed).toISOString(), ms: parsed };
    }
  }

  // Standard ISO or space-separated YYYY-MM-DD HH:mm:ss(.sss)
  const isoCandidate = /^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}/.test(cleaned)
    ? cleaned.replace(/\s+/, 'T') + (/[Z+-]\d{2}:?\d{2}$|Z$/i.test(cleaned) ? '' : 'Z')
    : cleaned;

  // Normalize compact offset +0000 -> +00:00
  const normalizedOffset = isoCandidate.replace(/([+-]\d{2})(\d{2})$/, '$1:$2');
  const parsed = Date.parse(normalizedOffset);
  if (!Number.isNaN(parsed)) {
    return { iso: new Date(parsed).toISOString(), ms: parsed };
  }

  return { iso: null, ms: null, warning: `Unparseable timestamp "${rawStr.slice(0, 48)}"` };
}

function getNestedValue(obj: Record<string, unknown>, pathExpr: string): unknown {
  const parts = pathExpr.split('.');
  let curr: unknown = obj;
  for (const part of parts) {
    if (
      curr &&
      typeof curr === 'object' &&
      !Array.isArray(curr) &&
      Object.prototype.hasOwnProperty.call(curr, part)
    ) {
      curr = (curr as Record<string, unknown>)[part];
    } else {
      return undefined;
    }
  }
  return curr;
}

function firstDefined(obj: Record<string, unknown>, paths: string[]): unknown {
  for (const p of paths) {
    const val = p.includes('.') ? getNestedValue(obj, p) : obj[p];
    if (val !== undefined && val !== null && val !== '') return val;
  }
  return undefined;
}

function extractTraceId(text: string): string | null {
  const match = text.match(
    /\b(?:trace_id|traceId|trace\.id|request_id|requestId|req_id|correlation_id|correlationId|span_id|spanId)[=:\s"]+([A-Za-z0-9\-_]{6,64})/i
  );
  return match ? match[1] : null;
}

function extractErrorCode(text: string, explicitCode?: unknown): string | null {
  if (typeof explicitCode === 'string' && explicitCode.trim().length > 0 && explicitCode.trim().length <= 48) {
    return explicitCode.trim();
  }
  if (typeof explicitCode === 'number' && Number.isFinite(explicitCode)) {
    return String(explicitCode);
  }
  const kvCodeMatch = text.match(/\b(?:error_code|errorCode|err_code)=["']?([A-Za-z0-9_.:-]{2,48})["']?/);
  if (kvCodeMatch) return kvCodeMatch[1];
  const errClassMatch = text.match(
    /\b(ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|EHOSTUNREACH|EPIPE|EADDRINUSE|OOMKiller|CrashLoopBackOff|SQLSTATE\[[0-9A-Z]+\]|TypeError|ReferenceError|RangeError|SyntaxError|ValueError|KeyError|NullPointerException|TimeoutException|ConnectionAcquireTimeoutError|SQLException|RuntimeError)\b/
  );
  if (errClassMatch) return errClassMatch[1];
  const httpMatch = text.match(/\bHTTP[/\s]?(?:1\.\d|2)?\s*([45]\d{2})\b|\b([5][0-9]{2})\s+(?:Internal|Bad Gateway|Service|Gateway)/i);
  if (httpMatch) return `HTTP_${httpMatch[1] ?? httpMatch[2]}`;
  return null;
}

function extractServiceDetailed(
  rawService: unknown,
  message: string
): { service: string; source: 'explicit' | 'inferred' | 'missing' } {
  if (rawService !== undefined && rawService !== null) {
    const cleaned = String(rawService).trim().replace(/^[\[(]|[\])]$/g, '');
    if (cleaned.length > 0 && cleaned.length <= 64) {
      return { service: cleaned, source: 'explicit' };
    }
  }
  const bracketSvc = message.match(/^\[([A-Za-z0-9_.-]{2,48})\]\s+/);
  if (bracketSvc) return { service: bracketSvc[1], source: 'inferred' };
  const kvSvc = message.match(/\b(?:service|service_name|component|module|logger|app)=["']?([A-Za-z0-9_.-]{2,48})["']?/i);
  if (kvSvc) return { service: kvSvc[1], source: 'inferred' };
  return { service: 'unknown', source: 'missing' };
}

function extractCompactMetadata(obj: Record<string, unknown>): Record<string, string | number | boolean> | undefined {
  const out: Record<string, string | number | boolean> = {};
  let count = 0;
  for (const key of METADATA_CANDIDATE_KEYS) {
    if (count >= 12) break;
    const val = obj[key];
    if (typeof val === 'string' && val.trim().length > 0 && val.length <= 120) {
      out[key] = val.trim();
      count++;
    } else if (typeof val === 'number' && Number.isFinite(val)) {
      out[key] = val;
      count++;
    } else if (typeof val === 'boolean') {
      out[key] = val;
      count++;
    }
  }
  return count > 0 ? out : undefined;
}

function mapSyslogPriToLevel(pri: number): LogLevel {
  const sev = pri % 8;
  if (sev <= 1) return 'FATAL';
  if (sev === 2) return 'CRITICAL';
  if (sev === 3) return 'ERROR';
  if (sev === 4) return 'WARNING';
  if (sev <= 6) return 'INFO';
  return 'DEBUG';
}

function mapHttpStatusToLevel(statusCode: number): LogLevel {
  if (statusCode >= 500) return 'ERROR';
  if (statusCode >= 400) return 'WARNING';
  if (statusCode >= 100 && statusCode < 400) return 'INFO';
  return 'UNKNOWN';
}

/**
 * Checks if a line is a stack trace continuation line (JS/Node, Java, Python, Go, C#).
 * Explicitly guards against swallowing timestamped headers or JSON objects.
 */
function isContinuationLine(line: string, prevEntry: ParsedLogEntry | undefined): boolean {
  const trimmed = line.trim();
  if (!trimmed) return false;

  // Never swallow a new JSON object line or a timestamp-prefixed log entry
  if (trimmed.startsWith('{') && trimmed.includes(':')) return false;
  if (/^\[?\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}/.test(trimmed)) return false;
  if (/^\[?(INFO|DEBUG|WARN|WARNING|ERROR|ERR|CRITICAL|CRIT|FATAL|TRACE)\]?\s+\[?\d{4}-\d{2}-\d{2}/i.test(trimmed)) {
    return false;
  }
  if (/^<\d{1,3}>1\s+\d{4}-\d{2}-\d{2}T/.test(trimmed)) return false;

  // Unambiguous stack trace lines
  if (/^\s*at\s+(?:async\s+)?[\w$.<>[\]]+\s*\(/.test(line)) return true;
  if (/^\s*at\s+(?:file:\/\/|\/|[A-Za-z]:\\)/.test(line)) return true;
  if (/^\s*File\s+"[^"]+",\s+line\s+\d+/.test(line)) return true;
  if (/^Traceback \(most recent call last\):/i.test(trimmed)) return true;
  if (/^Caused by:/i.test(trimmed)) return true;
  if (/^\s*\.\.\.\s+\d+\s+more\b/.test(line)) return true;
  if (/^goroutine\s+\d+\s+\[/.test(trimmed)) return true;
  if (/^\s+\S+\.go:\d+(?:\s+\+0x[0-9a-f]+)?$/i.test(line)) return true;
  if (/^\s{2,}(?:---|\w+(?:Error|Exception):)/.test(line)) return true;

  // Python final exception line following a traceback
  if (
    prevEntry?.stackTrace &&
    /Traceback|File\s+"/i.test(prevEntry.stackTrace) &&
    /^[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Exit|Interrupt)\b:/.test(trimmed)
  ) {
    return true;
  }

  // Generic indented continuation line after an error/warning/stacktrace entry
  if (/^\s{2,}\S/.test(line) && prevEntry) {
    return true;
  }

  return false;
}

/**
 * Parses a single RFC-4180 CSV record. Returns `{ fields, malformed }`.
 */
export function parseCsvRow(line: string): { fields: string[]; unclosedQuote: boolean } {
  const fields: string[] = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      fields.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  fields.push(current.trim());
  return { fields, unclosedQuote: inQuotes };
}

/**
 * Splits CSV text into logical records supporting quoted multi-line fields,
 * tracking each record's starting and ending 1-based line numbers.
 */
function splitCsvRecords(rawLines: string[]): Array<{ text: string; startLine: number; endLine: number; unclosedQuote: boolean }> {
  const records: Array<{ text: string; startLine: number; endLine: number; unclosedQuote: boolean }> = [];
  let buffer = '';
  let startLine = 1;
  let inQuotes = false;

  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i];
    if (buffer === '') {
      if (!line.trim()) continue;
      startLine = i + 1;
      buffer = line;
    } else {
      buffer += `\n${line}`;
    }

    for (let j = 0; j < line.length; j++) {
      if (line[j] === '"') {
        if (inQuotes && line[j + 1] === '"') {
          j++;
        } else {
          inQuotes = !inQuotes;
        }
      }
    }

    if (!inQuotes) {
      records.push({ text: buffer, startLine, endLine: i + 1, unclosedQuote: false });
      buffer = '';
    }
  }

  if (buffer !== '') {
    records.push({ text: buffer, startLine, endLine: rawLines.length, unclosedQuote: true });
  }

  return records;
}

/**
 * Parses a logfmt line into key/value pairs (e.g. ts=... level=error msg="...").
 */
function parseLogfmt(line: string): Record<string, string> | null {
  const pairRegex = /([A-Za-z_@][A-Za-z0-9_.-]*)=(?:"((?:\\.|[^"\\])*)"|([^\s]+))/g;
  const pairs: Record<string, string> = {};
  let count = 0;
  let matchedChars = 0;
  let m: RegExpExecArray | null;

  while ((m = pairRegex.exec(line)) !== null) {
    const key = m[1].toLowerCase();
    const val = m[2] !== undefined ? m[2].replace(/\\"/g, '"').replace(/\\\\/g, '\\') : m[3];
    pairs[key] = val;
    count++;
    matchedChars += m[0].length;
  }

  if (count < 2) return null;
  const nonWsLen = line.replace(/\s+/g, '').length;
  if (matchedChars / Math.max(1, nonWsLen) < 0.72) return null;

  const hasLogKey = ['ts', 'time', 'timestamp', 'level', 'lvl', 'severity', 'msg', 'message', 'service', 'err', 'error'].some(
    (k) => k in pairs
  );
  return hasLogKey ? pairs : null;
}

/**
 * Converts a parsed JSON object into a canonical ParsedLogEntry without fabricating missing fields.
 */
function jsonObjectToEntry(
  obj: Record<string, unknown>,
  lineNumber: number,
  endLineNumber: number,
  raw: string,
  sourceFormat: LogFormatType
): ParsedLogEntry {
  const tsVal = firstDefined(obj, [
    'timestamp',
    'time',
    'ts',
    '@timestamp',
    'datetime',
    'created_at',
    'event_time',
    'eventTime',
    'date',
  ]);
  const lvlVal = firstDefined(obj, [
    'level',
    'severity',
    'severity_text',
    'severityText',
    'lvl',
    'log.level',
    'loglevel',
  ]);
  const svcVal = firstDefined(obj, [
    'service',
    'service_name',
    'serviceName',
    'resource.service.name',
    'resource.service',
    'attributes.service',
    'kubernetes.container_name',
    'component',
    'logger',
    'app',
    'application',
    'source',
  ]);
  const msgRaw = firstDefined(obj, [
    'message',
    'msg',
    'event',
    'log',
    'error.message',
    'err.message',
    'exception.message',
    'error',
    'err',
    'description',
    'summary',
  ]);

  let message: string;
  if (typeof msgRaw === 'string') {
    message = msgRaw.trim();
  } else if (msgRaw && typeof msgRaw === 'object') {
    const nested = msgRaw as Record<string, unknown>;
    const innerMsg = firstDefined(nested, ['message', 'msg', 'description', 'name', 'type']);
    message = typeof innerMsg === 'string' ? innerMsg.trim() : JSON.stringify(msgRaw);
  } else if (msgRaw !== undefined && msgRaw !== null) {
    message = String(msgRaw);
  } else {
    // No message field: preserve compact JSON representation without inventing prose
    message = raw.trim().replace(/\s+/g, ' ');
  }

  const stackRaw = firstDefined(obj, [
    'stackTrace',
    'stack_trace',
    'stack',
    'stacktrace',
    'traceback',
    'error.stack',
    'err.stack',
    'exception.stacktrace',
    'exception.stack',
  ]);
  const stackTrace =
    typeof stackRaw === 'string' && stackRaw.trim()
      ? stackRaw.trim()
      : Array.isArray(stackRaw) && stackRaw.every((x) => typeof x === 'string')
        ? stackRaw.join('\n')
        : undefined;

  const traceRaw = firstDefined(obj, [
    'traceId',
    'trace_id',
    'trace.id',
    'requestId',
    'request_id',
    'req_id',
    'correlationId',
    'correlation_id',
    'spanId',
    'span_id',
    'context.traceId',
    'context.requestId',
  ]);

  const errorCodeRaw = firstDefined(obj, [
    'errorCode',
    'error_code',
    'error.code',
    'err.code',
    'error.type',
    'error.name',
    'exception.type',
    'http.status_code',
    'statusCode',
    'status_code',
    'code',
  ]);

  const ts = parseTimestamp(tsVal);
  const lvl =
    lvlVal !== undefined
      ? normalizeLogLevelDetailed(lvlVal as string | number, message)
      : typeof obj.statusCode === 'number' || typeof obj.status_code === 'number'
        ? {
            level: mapHttpStatusToLevel(Number(obj.statusCode ?? obj.status_code)),
            source: 'inferred' as const,
          }
        : normalizeLogLevelDetailed(undefined, message);

  const svc = extractServiceDetailed(svcVal, message);
  const traceId =
    typeof traceRaw === 'string' && traceRaw.trim()
      ? traceRaw.trim()
      : extractTraceId(raw);

  const warnings: string[] = [];
  if (ts.warning) warnings.push(ts.warning);
  if (msgRaw === undefined) warnings.push('Missing message field in JSON log object');

  return {
    lineNumber,
    endLineNumber: endLineNumber > lineNumber ? endLineNumber : undefined,
    timestamp: ts.iso,
    timestampMs: ts.ms,
    level: lvl.level,
    levelSource: lvl.source,
    service: svc.service,
    serviceSource: svc.source,
    traceId,
    errorCode: extractErrorCode(`${message}\n${stackTrace ?? ''}`, errorCodeRaw),
    message,
    normalizedMessage: normalizeMessageTemplate(message),
    raw,
    stackTrace,
    sourceFormat,
    parseWarning: warnings.length > 0 ? warnings.join('; ') : undefined,
    metadata: extractCompactMetadata(obj),
  };
}

/**
 * Computes overall format detection summary from per-entry sourceFormat counts.
 */
function buildFormatDetection(
  formatCounts: Map<LogFormatType, number>,
  fileName: string,
  forcedFormat?: LogFormatType
): FormatDetectionResult {
  if (forcedFormat) {
    return {
      format: forcedFormat,
      label: FORMAT_LABELS[forcedFormat],
      confidence: 0.98,
    };
  }

  const total = Array.from(formatCounts.values()).reduce((a, b) => a + b, 0);
  if (total === 0) {
    const ext = fileName.toLowerCase().split('.').pop();
    const fallback: LogFormatType = ext === 'txt' ? 'txt' : 'log';
    return { format: fallback, label: FORMAT_LABELS[fallback], confidence: 0.5 };
  }

  const ranked = Array.from(formatCounts.entries()).sort((a, b) => b[1] - a[1]);
  const [topFmt, topCount] = ranked[0];
  const topRatio = topCount / total;

  // Consider genuine mixed format when >=2 distinct structured/text formats each represent meaningful share
  const meaningful = ranked.filter(([, c]) => c / total >= 0.15);
  if (meaningful.length >= 2 && topRatio < 0.78) {
    return {
      format: 'mixed',
      label: FORMAT_LABELS.mixed,
      confidence: Number(topRatio.toFixed(2)),
      mixedFormats: meaningful.map(([format, count]) => ({ format, count })),
    };
  }

  return {
    format: topFmt,
    label: FORMAT_LABELS[topFmt],
    confidence: Number(topRatio.toFixed(2)),
    mixedFormats:
      ranked.length > 1 ? ranked.map(([format, count]) => ({ format, count })) : undefined,
  };
}

/**
 * Parses CSV log lines using header mapping, multi-line quoted record support,
 * and strict validation without dropping malformed rows.
 */
function parseCsvLogs(rawLines: string[], maxLines: number): ParseResult {
  const entries: ParsedLogEntry[] = [];
  let malformedLineCount = 0;

  if (rawLines.length === 0) {
    return {
      entries,
      totalRawLines: 0,
      malformedLineCount: 0,
      truncatedLineCount: 0,
      isTruncated: false,
      detectedFormat: 'csv',
      formatDetection: buildFormatDetection(new Map(), 'file.csv', 'csv'),
    };
  }

  const isTruncated = rawLines.length > maxLines;
  const truncatedLineCount = isTruncated ? rawLines.length - maxLines : 0;
  const boundedLines = isTruncated ? rawLines.slice(0, maxLines) : rawLines;

  const records = splitCsvRecords(boundedLines);
  if (records.length === 0) {
    return {
      entries,
      totalRawLines: rawLines.length,
      malformedLineCount: 0,
      truncatedLineCount,
      isTruncated,
      detectedFormat: 'csv',
      formatDetection: buildFormatDetection(new Map(), 'file.csv', 'csv'),
    };
  }

  const firstParsed = parseCsvRow(records[0].text);
  const firstRow = firstParsed.fields.map((h) => h.toLowerCase().trim());
  const hasHeader = firstRow.some((h) =>
    [
      'timestamp',
      'time',
      'date',
      '@timestamp',
      'created_at',
      'datetime',
      'level',
      'severity',
      'loglevel',
      'message',
      'msg',
      'log',
      'service',
      'component',
      'error',
      'stack',
      'stack_trace',
    ].includes(h)
  );

  const expectedCols = firstRow.length;
  const tsIdx = hasHeader
    ? firstRow.findIndex((h) => ['timestamp', 'time', 'date', '@timestamp', 'created_at', 'datetime'].includes(h))
    : 0;
  const lvlIdx = hasHeader
    ? firstRow.findIndex((h) => ['level', 'severity', 'loglevel', 'status'].includes(h))
    : 1;
  const svcIdx = hasHeader
    ? firstRow.findIndex((h) => ['service', 'component', 'source', 'module', 'logger', 'app'].includes(h))
    : -1;
  const msgIdx = hasHeader
    ? firstRow.findIndex((h) => ['message', 'msg', 'log', 'error', 'details', 'description'].includes(h))
    : 2;
  const stackIdx = hasHeader
    ? firstRow.findIndex((h) => ['stack', 'stacktrace', 'stack_trace', 'traceback'].includes(h))
    : -1;
  const traceIdx = hasHeader
    ? firstRow.findIndex((h) => ['trace_id', 'traceid', 'request_id', 'requestid', 'correlation_id'].includes(h))
    : -1;

  const startIdx = hasHeader ? 1 : 0;
  for (let i = startIdx; i < records.length; i++) {
    const rec = records[i];
    const parsedRow = parseCsvRow(rec.text);
    const cols = parsedRow.fields;
    const warnings: string[] = [];

    let isMalformed = false;
    if (rec.unclosedQuote || parsedRow.unclosedQuote) {
      isMalformed = true;
      warnings.push('Unclosed quoted field in CSV row');
    } else if (cols.length < 2 || (hasHeader && cols.length !== expectedCols)) {
      isMalformed = true;
      warnings.push(`Expected ${expectedCols} CSV columns, found ${cols.length}`);
    }

    const tsRaw = tsIdx >= 0 ? cols[tsIdx] : cols[0];
    const lvlRaw = lvlIdx >= 0 ? cols[lvlIdx] : undefined;
    const svcRaw = svcIdx >= 0 ? cols[svcIdx] : undefined;
    const msgRaw =
      msgIdx >= 0 && cols[msgIdx] !== undefined
        ? cols[msgIdx]
        : cols.slice(Math.max(0, cols.length - 1)).join(' ');
    const stackRaw = stackIdx >= 0 && cols[stackIdx] ? cols[stackIdx] : undefined;
    const traceRaw = traceIdx >= 0 && cols[traceIdx] ? cols[traceIdx] : undefined;

    const message = (msgRaw || rec.text).trim();
    const ts = parseTimestamp(tsRaw);
    if (ts.warning) warnings.push(ts.warning);

    const lvl = normalizeLogLevelDetailed(lvlRaw, message);
    const svc = extractServiceDetailed(svcRaw, message);
    if (isMalformed) malformedLineCount++;

    entries.push({
      lineNumber: rec.startLine,
      endLineNumber: rec.endLine > rec.startLine ? rec.endLine : undefined,
      timestamp: ts.iso,
      timestampMs: ts.ms,
      level: lvl.level,
      levelSource: lvl.source,
      service: svc.service,
      serviceSource: svc.source,
      traceId: traceRaw || extractTraceId(rec.text),
      errorCode: extractErrorCode(`${message}\n${stackRaw ?? ''}`),
      message,
      normalizedMessage: normalizeMessageTemplate(message),
      raw: rec.text,
      stackTrace: stackRaw,
      sourceFormat: 'csv',
      isMalformed: isMalformed || undefined,
      parseWarning: warnings.length > 0 ? warnings.join('; ') : undefined,
    });
  }

  return {
    entries,
    totalRawLines: rawLines.length,
    malformedLineCount,
    truncatedLineCount,
    isTruncated,
    detectedFormat: 'csv',
    formatDetection: buildFormatDetection(new Map([['csv', entries.length]]), 'file.csv', 'csv'),
  };
}

/**
 * Checks whether content looks like structured CSV by inspecting the first non-empty lines.
 */
function looksLikeCsv(rawLines: string[], ext: string): boolean {
  const sample: string[] = [];
  for (let i = 0; i < rawLines.length && sample.length < 24; i++) {
    if (rawLines[i].trim().length > 0) sample.push(rawLines[i]);
  }
  if (sample.length === 0) return false;
  if (sample[0].trim().startsWith('{') || sample[0].trim().startsWith('[')) {
    return false;
  }
  if (ext === 'csv') return true;

  // Content-based CSV detection (quote-aware for multi-line fields) even if uploaded as .txt / .log
  const records = splitCsvRecords(sample).filter((r) => !r.unclosedQuote).slice(0, 6);
  if (records.length < 2) return false;
  const firstCols = parseCsvRow(records[0].text).fields;
  if (firstCols.length < 3) return false;
  const headerLower = firstCols.map((h) => h.toLowerCase());
  const headerHits = headerLower.filter((h) =>
    ['timestamp', 'time', 'date', 'level', 'severity', 'message', 'msg', 'service', 'log'].includes(h)
  ).length;
  if (headerHits < 2) return false;

  const consistent = records.slice(1).every((rec) => {
    const c = parseCsvRow(rec.text).fields.length;
    return c === firstCols.length || Math.abs(c - firstCols.length) <= 1;
  });
  return consistent;
}

/**
 * Attempts to parse an entire file as a JSON array, JSON wrapper object, or single JSON object.
 * Returns null if the content is not a whole-document JSON structure (e.g., it is JSONL or plain text).
 */
function tryParseWholeJsonDocument(
  trimmed: string,
  totalRawLines: number,
  maxLines: number
): ParseResult | null {
  if (!trimmed.startsWith('[') && !trimmed.startsWith('{')) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }

  // Case 1: Top-level JSON Array
  if (Array.isArray(parsed)) {
    if (parsed.length === 0) {
      throw new Error('JSON log file contains an empty array with no log entries.');
    }
    const isTruncated = parsed.length > maxLines;
    const truncatedLineCount = isTruncated ? parsed.length - maxLines : 0;
    const slice = isTruncated ? parsed.slice(0, maxLines) : parsed;
    const entries: ParsedLogEntry[] = [];
    let malformedLineCount = 0;

    for (let i = 0; i < slice.length; i++) {
      const item = slice[i];
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const rawStr = JSON.stringify(item);
        entries.push(jsonObjectToEntry(item as Record<string, unknown>, i + 1, i + 1, rawStr, 'json-array'));
      } else {
        malformedLineCount++;
        const rawStr = typeof item === 'string' ? item : JSON.stringify(item);
        const lvl = normalizeLogLevelDetailed(undefined, rawStr);
        entries.push({
          lineNumber: i + 1,
          timestamp: null,
          timestampMs: null,
          level: lvl.level,
          levelSource: lvl.source,
          service: 'unknown',
          serviceSource: 'missing',
          traceId: extractTraceId(rawStr),
          errorCode: extractErrorCode(rawStr),
          message: rawStr,
          normalizedMessage: normalizeMessageTemplate(rawStr),
          raw: rawStr,
          sourceFormat: 'json-array',
          isMalformed: true,
          parseWarning: 'Array element is not a JSON object',
        });
      }
    }

    return {
      entries,
      totalRawLines,
      malformedLineCount,
      truncatedLineCount,
      isTruncated,
      detectedFormat: 'json-array',
      formatDetection: buildFormatDetection(new Map([['json-array', entries.length]]), 'file.json', 'json-array'),
    };
  }

  // Case 2: Wrapper JSON object or Single JSON log object
  if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>;
    for (const key of JSON_WRAPPER_KEYS) {
      const candidate = obj[key];
      if (Array.isArray(candidate) && candidate.length > 0 && candidate.some((x) => x && typeof x === 'object' && !Array.isArray(x))) {
        const isTruncated = candidate.length > maxLines;
        const truncatedLineCount = isTruncated ? candidate.length - maxLines : 0;
        const slice = isTruncated ? candidate.slice(0, maxLines) : candidate;
        const entries: ParsedLogEntry[] = [];
        let malformedLineCount = 0;

        for (let i = 0; i < slice.length; i++) {
          const item = slice[i];
          if (item && typeof item === 'object' && !Array.isArray(item)) {
            entries.push(
              jsonObjectToEntry(item as Record<string, unknown>, i + 1, i + 1, JSON.stringify(item), 'json-array')
            );
          } else {
            malformedLineCount++;
            const rawStr = typeof item === 'string' ? item : JSON.stringify(item);
            const lvl = normalizeLogLevelDetailed(undefined, rawStr);
            entries.push({
              lineNumber: i + 1,
              timestamp: null,
              timestampMs: null,
              level: lvl.level,
              levelSource: lvl.source,
              service: 'unknown',
              serviceSource: 'missing',
              traceId: extractTraceId(rawStr),
              errorCode: extractErrorCode(rawStr),
              message: rawStr,
              normalizedMessage: normalizeMessageTemplate(rawStr),
              raw: rawStr,
              sourceFormat: 'json-array',
              isMalformed: true,
              parseWarning: `Non-object element inside "${key}" array`,
            });
          }
        }

        return {
          entries,
          totalRawLines,
          malformedLineCount,
          truncatedLineCount,
          isTruncated,
          detectedFormat: 'json-array',
          formatDetection: buildFormatDetection(new Map([['json-array', entries.length]]), 'file.json', 'json-array'),
        };
      }
    }

    // Single JSON log object
    const entry = jsonObjectToEntry(obj, 1, totalRawLines, trimmed, 'json-object');
    return {
      entries: [entry],
      totalRawLines,
      malformedLineCount: 0,
      truncatedLineCount: 0,
      isTruncated: false,
      detectedFormat: 'json-object',
      formatDetection: buildFormatDetection(new Map([['json-object', 1]]), 'file.json', 'json-object'),
    };
  }

  return null;
}

// Precompiled line regexes
const RE_BRACKET_LEVEL_FIRST =
  /^\[?(INFO|DEBUG|WARN|WARNING|ERROR|ERR|CRITICAL|CRIT|FATAL|TRACE|NOTICE)\]?\s+\[?(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\]?(?:\s+\[([A-Za-z0-9_.:/-]+)\])?\s+(.*)$/i;
const RE_ISO_FIRST =
  /^\[?(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s*(?:[|\-]\s*)?(?:\[?([A-Za-z]+)\]?\s+)?(?:\[([A-Za-z0-9_.:/-]+)\]\s+)?(.*)$/;
const RE_LOG4J_DASH =
  /^(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?)\s+-\s+([A-Za-z0-9_.:/-]+)\s+-\s+(TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|ERR|CRITICAL|CRIT|FATAL)\s+-\s+(.*)$/i;
const RE_PIPE_DELIMITED =
  /^(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\s*\|\s*([A-Za-z]+)\s*\|\s*([^|]+?)\s*\|\s*(.*)$/;
const RE_RFC5424 =
  /^<(\d{1,3})>1\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(?:-|\[[^\]]*\])\s*(.*)$/;
const RE_SYSLOG_3164 =
  /^(?:<(\d{1,3})>)?([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+([A-Za-z0-9_.-]+)\s+([A-Za-z0-9_.\-/[\]]+):\s+(.*)$/;
const RE_CLF =
  /^(\S+)\s+\S+\s+\S+\s+\[(\d{1,2}\/[A-Za-z]{3}\/\d{4}:\d{2}:\d{2}:\d{2}(?:\s*[+-]\d{4})?)\]\s+"([^"]+)"\s+(\d{3})\s+(\S+)(?:\s+"[^"]*"\s+"[^"]*")?/;

/**
 * Stateful line-by-line parser supporting plain text, JSONL, pretty-printed multi-line
 * JSON objects, logfmt, syslog RFC 3164/5424, Apache/Nginx CLF, and multi-line stack traces.
 */
class IncrementalLineParser {
  entries: ParsedLogEntry[] = [];
  totalRawLines = 0;
  malformedLineCount = 0;
  truncatedLineCount = 0;
  isTruncated = false;
  formatCounts = new Map<LogFormatType, number>();

  private readonly maxLines: number;
  private readonly defaultTextFormat: 'log' | 'txt';
  private pendingJsonLines: string[] = [];
  private pendingJsonStartLine = 0;
  private pendingJsonBraceDepth = 0;
  private pendingJsonInString = false;
  private pendingJsonEscaped = false;

  constructor(fileName: string, maxLines: number) {
    this.maxLines = maxLines;
    const ext = fileName.toLowerCase().split('.').pop();
    this.defaultTextFormat = ext === 'txt' ? 'txt' : 'log';
  }

  private bumpFormat(fmt: LogFormatType) {
    this.formatCounts.set(fmt, (this.formatCounts.get(fmt) ?? 0) + 1);
  }

  private updateJsonDepth(line: string) {
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (this.pendingJsonEscaped) {
        this.pendingJsonEscaped = false;
        continue;
      }
      if (ch === '\\' && this.pendingJsonInString) {
        this.pendingJsonEscaped = true;
        continue;
      }
      if (ch === '"') {
        this.pendingJsonInString = !this.pendingJsonInString;
        continue;
      }
      if (!this.pendingJsonInString) {
        if (ch === '{') this.pendingJsonBraceDepth++;
        else if (ch === '}') this.pendingJsonBraceDepth--;
      }
    }
  }

  private flushPendingJson() {
    if (this.pendingJsonLines.length === 0) return;
    const raw = this.pendingJsonLines.join('\n');
    const startLine = this.pendingJsonStartLine;
    const endLine = startLine + this.pendingJsonLines.length - 1;
    this.pendingJsonLines = [];
    this.pendingJsonBraceDepth = 0;
    this.pendingJsonInString = false;
    this.pendingJsonEscaped = false;

    try {
      const obj = JSON.parse(raw.trim()) as unknown;
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
        this.bumpFormat('json-lines');
        this.entries.push(
          jsonObjectToEntry(obj as Record<string, unknown>, startLine, endLine, raw, 'json-lines')
        );
        return;
      }
    } catch {
      // Preserve malformed JSON entry verbatim instead of silently dropping it
    }

    this.malformedLineCount++;
    const lvl = normalizeLogLevelDetailed(undefined, raw);
    this.bumpFormat('json-lines');
    this.entries.push({
      lineNumber: startLine,
      endLineNumber: endLine > startLine ? endLine : undefined,
      timestamp: null,
      timestampMs: null,
      level: lvl.level,
      levelSource: lvl.source,
      service: 'unknown',
      serviceSource: 'missing',
      traceId: extractTraceId(raw),
      errorCode: extractErrorCode(raw),
      message: raw.trim().replace(/\s+/g, ' '),
      normalizedMessage: normalizeMessageTemplate(raw.trim()),
      raw,
      sourceFormat: 'json-lines',
      isMalformed: true,
      parseWarning: 'Malformed or truncated JSON log entry',
    });
  }

  feedLine(raw: string): void {
    this.totalRawLines++;
    const lineNumber = this.totalRawLines;

    if (lineNumber > this.maxLines) {
      this.isTruncated = true;
      this.truncatedLineCount++;
      return;
    }

    const safeRaw =
      raw.length > MAX_LINE_LENGTH
        ? `${raw.slice(0, MAX_LINE_LENGTH)} [LINE_TRUNCATED]`
        : raw;
    const trimmed = safeRaw.trim();
    raw = safeRaw;

    // If collecting a pretty-printed multi-line JSON object
    if (this.pendingJsonLines.length > 0) {
      this.pendingJsonLines.push(raw);
      this.updateJsonDepth(raw);
      if (this.pendingJsonBraceDepth <= 0 || this.pendingJsonLines.length >= 200) {
        this.flushPendingJson();
      }
      return;
    }

    if (!trimmed) return;

    // 1. Single-line JSON object (JSON Lines / NDJSON)
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      try {
        const obj = JSON.parse(trimmed) as unknown;
        if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
          this.bumpFormat('json-lines');
          this.entries.push(
            jsonObjectToEntry(obj as Record<string, unknown>, lineNumber, lineNumber, raw, 'json-lines')
          );
          return;
        }
      } catch {
        // Record explicitly as malformed JSON line without dropping
        this.malformedLineCount++;
        const lvl = normalizeLogLevelDetailed(undefined, trimmed);
        this.bumpFormat('json-lines');
        this.entries.push({
          lineNumber,
          timestamp: null,
          timestampMs: null,
          level: lvl.level,
          levelSource: lvl.source,
          service: 'unknown',
          serviceSource: 'missing',
          traceId: extractTraceId(trimmed),
          errorCode: extractErrorCode(trimmed),
          message: trimmed,
          normalizedMessage: normalizeMessageTemplate(trimmed),
          raw,
          sourceFormat: 'json-lines',
          isMalformed: true,
          parseWarning: 'Invalid JSON syntax on log line',
        });
        return;
      }
    }

    // 1b. Start of multi-line JSON object
    if (trimmed === '{' || (trimmed.startsWith('{') && trimmed.includes(':'))) {
      this.pendingJsonStartLine = lineNumber;
      this.pendingJsonLines = [raw];
      this.pendingJsonBraceDepth = 0;
      this.pendingJsonInString = false;
      this.pendingJsonEscaped = false;
      this.updateJsonDepth(raw);
      if (this.pendingJsonBraceDepth <= 0) {
        this.flushPendingJson();
      }
      return;
    }

    // 2. Attach stack-trace / indented continuation lines to the previous entry
    const prev = this.entries[this.entries.length - 1];
    if (prev && isContinuationLine(raw, prev)) {
      prev.stackTrace = prev.stackTrace ? `${prev.stackTrace}\n${raw}` : raw;
      prev.raw = `${prev.raw}\n${raw}`;
      prev.endLineNumber = lineNumber;
      if (!prev.errorCode) {
        prev.errorCode = extractErrorCode(raw);
      }
      return;
    }

    // 3. Syslog RFC 5424: <PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG
    const rfc5424Match = raw.match(RE_RFC5424);
    if (rfc5424Match) {
      const [, priStr, rawTs, host, appName, , , msgBody] = rfc5424Match;
      const ts = parseTimestamp(rawTs);
      const level = mapSyslogPriToLevel(Number(priStr));
      const cleanMsg = msgBody.trim() || raw.trim();
      const svc =
        appName && appName !== '-'
          ? { service: appName, source: 'explicit' as const }
          : extractServiceDetailed(undefined, cleanMsg);
      this.bumpFormat('syslog');
      this.entries.push({
        lineNumber,
        timestamp: ts.iso,
        timestampMs: ts.ms,
        level,
        levelSource: 'explicit',
        service: svc.service,
        serviceSource: svc.source,
        traceId: extractTraceId(raw),
        errorCode: extractErrorCode(cleanMsg),
        message: cleanMsg,
        normalizedMessage: normalizeMessageTemplate(cleanMsg),
        raw,
        sourceFormat: 'syslog',
        parseWarning: ts.warning,
        metadata: host && host !== '-' ? { host } : undefined,
      });
      return;
    }

    // 4. Apache/Nginx Common or Combined Log Format
    const clfMatch = raw.match(RE_CLF);
    if (clfMatch) {
      const [, clientIp, rawTs, requestLine, statusStr, bytesStr] = clfMatch;
      const statusCode = Number(statusStr);
      const ts = parseTimestamp(rawTs);
      const level = mapHttpStatusToLevel(statusCode);
      const message = `${requestLine} -> HTTP ${statusCode} (${bytesStr} bytes) from ${clientIp}`;
      this.bumpFormat('clf');
      this.entries.push({
        lineNumber,
        timestamp: ts.iso,
        timestampMs: ts.ms,
        level,
        levelSource: 'inferred',
        service: 'http-access',
        serviceSource: 'inferred',
        traceId: extractTraceId(raw),
        errorCode: statusCode >= 400 ? `HTTP_${statusCode}` : null,
        message,
        normalizedMessage: normalizeMessageTemplate(message),
        raw,
        sourceFormat: 'clf',
        parseWarning: ts.warning,
        metadata: {
          statusCode,
          host: clientIp,
        },
      });
      return;
    }

    // 5. Pipe-delimited: 2026-12-21T09:00:00Z | ERROR | auth | message
    const pipeMatch = raw.match(RE_PIPE_DELIMITED);
    if (pipeMatch && EXPLICIT_LEVEL_TOKENS.has(pipeMatch[2].trim().toUpperCase())) {
      const [, rawTs, rawLvl, rawSvc, rest] = pipeMatch;
      const ts = parseTimestamp(rawTs);
      const lvl = normalizeLogLevelDetailed(rawLvl, rest);
      const svc = extractServiceDetailed(rawSvc, rest);
      const cleanMsg = rest.trim() || raw.trim();
      this.bumpFormat(this.defaultTextFormat);
      this.entries.push({
        lineNumber,
        timestamp: ts.iso,
        timestampMs: ts.ms,
        level: lvl.level,
        levelSource: lvl.source,
        service: svc.service,
        serviceSource: svc.source,
        traceId: extractTraceId(raw),
        errorCode: extractErrorCode(cleanMsg),
        message: cleanMsg,
        normalizedMessage: normalizeMessageTemplate(cleanMsg),
        raw,
        sourceFormat: this.defaultTextFormat,
        parseWarning: ts.warning,
      });
      return;
    }

    // 6. Log4j/Python dash-delimited: 2026-12-21 09:00:00,123 - app.auth - ERROR - msg
    const dashMatch = raw.match(RE_LOG4J_DASH);
    if (dashMatch) {
      const [, rawTs, rawSvc, rawLvl, rest] = dashMatch;
      const ts = parseTimestamp(rawTs);
      const lvl = normalizeLogLevelDetailed(rawLvl, rest);
      const svc = extractServiceDetailed(rawSvc, rest);
      const cleanMsg = rest.trim() || raw.trim();
      this.bumpFormat(this.defaultTextFormat);
      this.entries.push({
        lineNumber,
        timestamp: ts.iso,
        timestampMs: ts.ms,
        level: lvl.level,
        levelSource: lvl.source,
        service: svc.service,
        serviceSource: svc.source,
        traceId: extractTraceId(raw),
        errorCode: extractErrorCode(cleanMsg),
        message: cleanMsg,
        normalizedMessage: normalizeMessageTemplate(cleanMsg),
        raw,
        sourceFormat: this.defaultTextFormat,
        parseWarning: ts.warning,
      });
      return;
    }

    // 7. Bracket level first: [ERROR] [2026-12-21 09:00:00] [svc] message
    const lvlFirstMatch = raw.match(RE_BRACKET_LEVEL_FIRST);
    if (lvlFirstMatch) {
      const [, rawLvl, rawTs, maybeSvc, msg] = lvlFirstMatch;
      const ts = parseTimestamp(rawTs);
      const lvl = normalizeLogLevelDetailed(rawLvl, msg);
      const cleanMsg = msg.trim();
      const svc = extractServiceDetailed(maybeSvc, cleanMsg);
      this.bumpFormat(this.defaultTextFormat);
      this.entries.push({
        lineNumber,
        timestamp: ts.iso,
        timestampMs: ts.ms,
        level: lvl.level,
        levelSource: lvl.source,
        service: svc.service,
        serviceSource: svc.source,
        traceId: extractTraceId(raw),
        errorCode: extractErrorCode(cleanMsg),
        message: cleanMsg,
        normalizedMessage: normalizeMessageTemplate(cleanMsg),
        raw,
        sourceFormat: this.defaultTextFormat,
        parseWarning: ts.warning,
      });
      return;
    }

    // 8. ISO timestamp first: 2026-12-21T09:00:00Z ERROR [service] message
    const isoMatch = raw.match(RE_ISO_FIRST);
    if (isoMatch) {
      const [, rawTs, maybeLvl, maybeSvc, rest] = isoMatch;
      const ts = parseTimestamp(rawTs);
      let lvl: { level: LogLevel; source: 'explicit' | 'inferred' | 'missing' };
      let messageBody = rest;
      let serviceHint: string | undefined = maybeSvc;

      if (maybeLvl && EXPLICIT_LEVEL_TOKENS.has(maybeLvl.toUpperCase())) {
        lvl = normalizeLogLevelDetailed(maybeLvl, rest);
      } else {
        messageBody = [maybeLvl, maybeSvc ? `[${maybeSvc}]` : '', rest].filter(Boolean).join(' ');
        serviceHint = undefined;
        lvl = normalizeLogLevelDetailed(undefined, messageBody);
      }

      const cleanMsg = messageBody.replace(/^[-:|]\s*/, '').trim() || raw.trim();
      const svc = extractServiceDetailed(serviceHint, cleanMsg);
      this.bumpFormat(this.defaultTextFormat);
      this.entries.push({
        lineNumber,
        timestamp: ts.iso,
        timestampMs: ts.ms,
        level: lvl.level,
        levelSource: lvl.source,
        service: svc.service,
        serviceSource: svc.source,
        traceId: extractTraceId(raw),
        errorCode: extractErrorCode(cleanMsg),
        message: cleanMsg,
        normalizedMessage: normalizeMessageTemplate(cleanMsg),
        raw,
        sourceFormat: this.defaultTextFormat,
        parseWarning: ts.warning,
      });
      return;
    }

    // 9. Syslog RFC 3164: Dec 21 09:14:20 host service[pid]: message
    const syslogMatch = raw.match(RE_SYSLOG_3164);
    if (syslogMatch) {
      const [, priStr, rawTs, host, rawSvc, msg] = syslogMatch;
      const ts = parseTimestamp(rawTs);
      const lvl = priStr
        ? { level: mapSyslogPriToLevel(Number(priStr)), source: 'explicit' as const }
        : normalizeLogLevelDetailed(undefined, msg);
      const svc = extractServiceDetailed(rawSvc.replace(/\[\d+\]$/, ''), msg);
      this.bumpFormat('syslog');
      this.entries.push({
        lineNumber,
        timestamp: ts.iso,
        timestampMs: ts.ms,
        level: lvl.level,
        levelSource: lvl.source,
        service: svc.service,
        serviceSource: svc.source,
        traceId: extractTraceId(raw),
        errorCode: extractErrorCode(msg),
        message: msg.trim(),
        normalizedMessage: normalizeMessageTemplate(msg.trim()),
        raw,
        sourceFormat: 'syslog',
        parseWarning: ts.warning,
        metadata: host ? { host } : undefined,
      });
      return;
    }

    // 10. Logfmt: ts=2026-... level=error service=auth msg="..."
    const logfmt = parseLogfmt(trimmed);
    if (logfmt) {
      const ts = parseTimestamp(logfmt.timestamp ?? logfmt.ts ?? logfmt.time ?? logfmt['@timestamp']);
      const rawLvl = logfmt.level ?? logfmt.lvl ?? logfmt.severity;
      const msg = (logfmt.msg ?? logfmt.message ?? logfmt.error ?? logfmt.err ?? trimmed).trim();
      const lvl = normalizeLogLevelDetailed(rawLvl, msg);
      const svc = extractServiceDetailed(
        logfmt.service ?? logfmt.component ?? logfmt.logger ?? logfmt.app,
        msg
      );
      const traceId = logfmt.trace_id ?? logfmt.traceid ?? logfmt.request_id ?? logfmt.req_id ?? extractTraceId(raw);
      this.bumpFormat('logfmt');
      this.entries.push({
        lineNumber,
        timestamp: ts.iso,
        timestampMs: ts.ms,
        level: lvl.level,
        levelSource: lvl.source,
        service: svc.service,
        serviceSource: svc.source,
        traceId,
        errorCode: extractErrorCode(msg, logfmt.code ?? logfmt.status),
        message: msg,
        normalizedMessage: normalizeMessageTemplate(msg),
        raw,
        sourceFormat: 'logfmt',
        parseWarning: ts.warning,
        metadata: extractCompactMetadata(logfmt),
      });
      return;
    }

    // 11. Fallback unstructured line — never drop, never fabricate service/timestamp
    const fallbackLevelMatch = raw.match(
      /\b(TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|ERR|CRITICAL|CRIT|FATAL|PANIC)\b/i
    );
    const lvl = normalizeLogLevelDetailed(fallbackLevelMatch?.[1], raw);
    const svc = extractServiceDetailed(undefined, raw);
    const isGarbage = lvl.level === 'UNKNOWN' && !/[A-Za-z0-9]{3,}/.test(raw);
    if (isGarbage) {
      this.malformedLineCount++;
    }
    this.bumpFormat(this.defaultTextFormat);
    this.entries.push({
      lineNumber,
      timestamp: null,
      timestampMs: null,
      level: lvl.level,
      levelSource: lvl.source,
      service: svc.service,
      serviceSource: svc.source,
      traceId: extractTraceId(raw),
      errorCode: extractErrorCode(raw),
      message: trimmed,
      normalizedMessage: normalizeMessageTemplate(trimmed),
      raw,
      sourceFormat: this.defaultTextFormat,
      isMalformed: isGarbage || undefined,
      parseWarning: isGarbage ? 'Unstructured or malformed line' : undefined,
    });
  }

  finish(fileName: string): ParseResult {
    this.flushPendingJson();

    if (this.entries.length === 0) {
      throw new Error('No parseable log entries were found in the uploaded file.');
    }

    const formatDetection = buildFormatDetection(this.formatCounts, fileName);
    return {
      entries: this.entries,
      totalRawLines: this.totalRawLines,
      malformedLineCount: this.malformedLineCount,
      truncatedLineCount: this.truncatedLineCount,
      isTruncated: this.isTruncated,
      detectedFormat: formatDetection.format,
      formatDetection,
    };
  }
}

/**
 * Parses unstructured text, JSONL, JSON arrays/objects, CSV, syslog, CLF, or logfmt logs.
 * Preserves original raw lines and reports truncation/malformed lines explicitly.
 */
export function parseLogContent(
  content: string,
  fileName: string,
  options?: ParseOptions
): ParseResult {
  const maxLines = options?.maxLines ?? DEFAULT_MAX_LINES;
  const normalizedContent = content.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const trimmedFull = normalizedContent.trim();

  if (!trimmedFull) {
    throw new Error('The uploaded file is empty or contains only whitespace.');
  }

  const rawLines = normalizedContent.split('\n');
  while (rawLines.length > 0 && rawLines[rawLines.length - 1].trim() === '') {
    rawLines.pop();
  }

  if (rawLines.length === 0) {
    throw new Error('The uploaded file is empty or contains only whitespace.');
  }

  const ext = fileName.toLowerCase().split('.').pop() ?? 'log';

  // Whole-document JSON array / wrapper object / single JSON object
  const jsonDocResult = tryParseWholeJsonDocument(trimmedFull, rawLines.length, maxLines);
  if (jsonDocResult) {
    return jsonDocResult;
  }

  // If user uploaded a .json file that is neither a valid JSON document nor valid JSON lines, reject clearly if invalid single doc
  if (ext === 'json' && (trimmedFull.startsWith('[') || (trimmedFull.startsWith('{') && !trimmedFull.includes('\n{')))) {
    throw new Error('Invalid JSON file. Verify JSON syntax or upload newline-delimited JSON (.jsonl/.ndjson).');
  }

  // CSV detection (by extension or content header sniffing)
  if (looksLikeCsv(rawLines, ext)) {
    const csvResult = parseCsvLogs(rawLines, maxLines);
    if (csvResult.entries.length === 0) {
      throw new Error('CSV file contains a header or empty rows with no log entries.');
    }
    return csvResult;
  }

  const parser = new IncrementalLineParser(fileName, maxLines);
  for (let i = 0; i < rawLines.length; i++) {
    parser.feedLine(rawLines[i]);
  }
  return parser.finish(fileName);
}

/**
 * Streams and parses arbitrarily large log sources chunk-by-chunk using line-boundary
 * buffering and UTF-8 safe decoding, yielding to the event loop between chunks.
 */
export async function parseLogStream(
  source: AsyncIterable<string | Buffer> | Iterable<string | Buffer>,
  fileName: string,
  options?: ParseOptions
): Promise<ParseResult> {
  const maxLines = options?.maxLines ?? DEFAULT_MAX_LINES;
  const ext = fileName.toLowerCase().split('.').pop() ?? 'log';
  const decoder = new StringDecoder('utf8');

  let carry = '';
  let bomStripped = false;
  let chunkIndex = 0;

  // For JSON arrays/wrapper objects or CSV files, collect bounded chunks to parse multi-line structures safely
  let mode: 'undecided' | 'line-stream' | 'whole-doc' = 'undecided';
  const collectedLines: string[] = [];
  let wholeDocChunks: string[] = [];
  let parser: IncrementalLineParser | null = null;

  const processLine = (line: string) => {
    if (mode === 'line-stream' && parser) {
      parser.feedLine(line);
    } else if (mode === 'whole-doc') {
      collectedLines.push(line);
    }
  };

  for await (const rawChunk of source) {
    let text = typeof rawChunk === 'string' ? rawChunk : decoder.write(rawChunk);
    if (!bomStripped) {
      text = text.replace(/^\uFEFF/, '');
      bomStripped = true;
    }

    if (mode === 'undecided') {
      const sample = (carry + text).trimStart();
      if (!sample) {
        carry += text;
        continue;
      }
      if (ext === 'csv' || sample.startsWith('[') || ext === 'json') {
        mode = 'whole-doc';
        wholeDocChunks.push(carry + text);
        carry = '';
        continue;
      }
      // Check first two non-empty lines for CSV header saved as .txt/.log
      const previewLines = (carry + text).replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
      if (looksLikeCsv(previewLines, ext)) {
        mode = 'whole-doc';
        wholeDocChunks.push(carry + text);
        carry = '';
        continue;
      }
      mode = 'line-stream';
      parser = new IncrementalLineParser(fileName, maxLines);
    }

    if (mode === 'whole-doc') {
      wholeDocChunks.push(text);
    } else {
      const combined = (carry + text).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
      const parts = combined.split('\n');
      carry = parts.pop() ?? '';
      for (let i = 0; i < parts.length; i++) {
        processLine(parts[i]);
      }
      options?.onChunk?.({
        linesProcessed: parser?.totalRawLines ?? 0,
        entriesParsed: parser?.entries.length ?? 0,
      });
    }

    chunkIndex++;
    if (chunkIndex % 4 === 0) {
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
  }

  const tail = decoder.end();
  if (mode === 'undecided') {
    const combined = (carry + tail).trim();
    if (!combined) {
      throw new Error('The uploaded file is empty or contains only whitespace.');
    }
    return parseLogContent(carry + tail, fileName, options);
  }

  if (mode === 'whole-doc') {
    const full = wholeDocChunks.join('') + tail;
    wholeDocChunks = [];
    return parseLogContent(full, fileName, options);
  }

  const finalCombined = (carry + tail).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  if (finalCombined.length > 0) {
    const finalParts = finalCombined.split('\n');
    while (finalParts.length > 0 && finalParts[finalParts.length - 1].trim() === '') {
      finalParts.pop();
    }
    for (const line of finalParts) {
      processLine(line);
    }
  }

  return parser!.finish(fileName);
}
