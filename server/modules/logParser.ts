import type { LogLevel, ParsedLogEntry } from '../../src/types/logsense.ts';

export interface ParseResult {
  entries: ParsedLogEntry[];
  totalRawLines: number;
  malformedLineCount: number;
  detectedFormat: 'log' | 'csv' | 'json-lines' | 'txt';
}

const MAX_LINES = 50000;

/**
 * Normalizes raw severity tokens into canonical LogSense severity levels.
 */
export function normalizeLogLevel(rawLevel: string | undefined | null, message = ''): LogLevel {
  const token = (rawLevel ?? '').trim().toUpperCase();
  if (token === 'INFO' || token === 'INF' || token === 'INFORMATION') return 'INFO';
  if (token === 'DEBUG' || token === 'DBG' || token === 'TRACE' || token === 'VERBOSE') return 'DEBUG';
  if (token === 'WARN' || token === 'WARNING' || token === 'WRN') return 'WARNING';
  if (token === 'ERR' || token === 'ERROR' || token === 'SEVERE') return 'ERROR';
  if (token === 'CRIT' || token === 'CRITICAL') return 'CRITICAL';
  if (token === 'FATAL' || token === 'EMERG' || token === 'EMERGENCY' || token === 'ALERT' || token === 'PANIC') {
    return 'FATAL';
  }

  // Infer severity if no explicit level token was matched
  const upperMsg = message.toUpperCase();
  if (/\b(FATAL|PANIC|SEGFAULT|KERNEL PANIC|OOMKILLER|OUT OF MEMORY KILL)\b/.test(upperMsg)) return 'FATAL';
  if (/\b(CRITICAL|CRIT|UNRECOVERABLE|SERVICE DOWN|SYSTEM HALTED)\b/.test(upperMsg)) return 'CRITICAL';
  if (/\b(EXCEPTION|FAILED|FAILURE|TIMEOUT|TIMED OUT|ECONNREFUSED|CRASHED|ERROR|500 INTERNAL)\b/.test(upperMsg)) {
    return 'ERROR';
  }
  if (/\b(WARN|WARNING|RETRYING|DEPRECATED|HIGH LATENCY|SLOW QUERY|THRESHOLD EXCEEDED)\b/.test(upperMsg)) {
    return 'WARNING';
  }
  if (/\b(DEBUG|TRACE)\b/.test(upperMsg)) return 'DEBUG';

  return 'UNKNOWN';
}

/**
 * Produces a normalized structural template of a log message by replacing
 * variable tokens (IPs, UUIDs, numbers, hex hashes, quoted IDs) so similar
 * messages can be grouped and clustered reliably.
 */
export function normalizeMessageTemplate(message: string): string {
  return message
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '<UUID>')
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b/g, '<IP>')
    .replace(/\b0x[0-9a-f]+\b/gi, '<HEX>')
    .replace(/\b[0-9a-f]{16,}\b/gi, '<HASH>')
    .replace(/(["'])(?:(?=(\\?))\2.)*?\1/g, '<STR>')
    .replace(/\b\d+(?:\.\d+)?(?:ms|s|m|h|MB|GB|KB|bytes|%)?\b/g, '<NUM>')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Parses common timestamp formats into ISO strings + epoch milliseconds.
 */
function parseTimestamp(rawTs: string | undefined | null): { iso: string | null; ms: number | null } {
  if (!rawTs) return { iso: null, ms: null };
  const cleaned = rawTs.trim().replace(',', '.');

  // Apache/Nginx format: 21/Dec/2026:09:14:20 +0000
  const clfMatch = cleaned.match(
    /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})(?:\s*([+-]\d{4}))?$/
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
    ? cleaned.replace(/\s+/, 'T') + (/[Z+-]\d{0,4}$/.test(cleaned) ? '' : 'Z')
    : cleaned;

  const parsed = Date.parse(isoCandidate);
  if (!Number.isNaN(parsed)) {
    return { iso: new Date(parsed).toISOString(), ms: parsed };
  }

  return { iso: rawTs.trim(), ms: null };
}

/**
 * RFC-4180 compliant single-line CSV parser supporting quoted fields.
 */
function parseCsvRow(line: string): string[] {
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
  return fields;
}

function extractTraceId(text: string): string | null {
  const match = text.match(/\b(?:trace_id|traceId|request_id|req_id|correlation_id|span_id)[=:\s]+([A-Za-z0-9\-_]{6,48})/i);
  return match ? match[1] : null;
}

function extractService(rawService: string | undefined, message: string): string {
  if (rawService && rawService.trim().length > 0 && rawService.trim().length <= 48) {
    return rawService.trim().replace(/^[\[(]|[\])]$/g, '');
  }
  const bracketSvc = message.match(/^\[([A-Za-z0-9_.-]{2,36})\]\s+/);
  if (bracketSvc) return bracketSvc[1];
  const kvSvc = message.match(/\b(?:service|component|module)=([A-Za-z0-9_.-]{2,36})\b/i);
  if (kvSvc) return kvSvc[1];
  return 'application';
}

function isContinuationLine(line: string): boolean {
  return (
    /^\s+(?:at\s+|File\s+"|\.\.\.\s+\d+\s+more|Caused by:)/i.test(line) ||
    /^Traceback \(most recent call last\):/i.test(line) ||
    /^Caused by:/i.test(line) ||
    /^\s{2,}\S/.test(line)
  );
}

/**
 * Parses CSV log files using header mapping or positional fallback.
 */
function parseCsvLogs(lines: string[]): ParseResult {
  const entries: ParsedLogEntry[] = [];
  let malformedLineCount = 0;

  if (lines.length === 0) {
    return { entries, totalRawLines: 0, malformedLineCount: 0, detectedFormat: 'csv' };
  }

  const firstRow = parseCsvRow(lines[0]).map((h) => h.toLowerCase());
  const hasHeader = firstRow.some((h) =>
    ['timestamp', 'time', 'date', 'level', 'severity', 'message', 'msg', 'log', 'service'].includes(h)
  );

  const tsIdx = hasHeader ? firstRow.findIndex((h) => ['timestamp', 'time', 'date', 'created_at', 'datetime'].includes(h)) : 0;
  const lvlIdx = hasHeader ? firstRow.findIndex((h) => ['level', 'severity', 'loglevel', 'status'].includes(h)) : 1;
  const svcIdx = hasHeader ? firstRow.findIndex((h) => ['service', 'component', 'source', 'module', 'logger'].includes(h)) : -1;
  const msgIdx = hasHeader ? firstRow.findIndex((h) => ['message', 'msg', 'log', 'error', 'details', 'description'].includes(h)) : 2;

  const startIdx = hasHeader ? 1 : 0;
  for (let i = startIdx; i < lines.length; i++) {
    const raw = lines[i];
    if (!raw.trim()) continue;

    const cols = parseCsvRow(raw);
    if (cols.length < 2) {
      malformedLineCount++;
    }

    const tsRaw = tsIdx >= 0 ? cols[tsIdx] : cols[0];
    const lvlRaw = lvlIdx >= 0 ? cols[lvlIdx] : undefined;
    const svcRaw = svcIdx >= 0 ? cols[svcIdx] : undefined;
    const msgRaw =
      msgIdx >= 0 && cols[msgIdx] !== undefined
        ? cols[msgIdx]
        : cols.slice(Math.max(0, cols.length - 1)).join(' ');

    const message = (msgRaw || raw).trim();
    const ts = parseTimestamp(tsRaw);
    const level = normalizeLogLevel(lvlRaw, message);
    const service = extractService(svcRaw, message);

    entries.push({
      lineNumber: i + 1,
      timestamp: ts.iso,
      timestampMs: ts.ms,
      level,
      service,
      traceId: extractTraceId(raw),
      message,
      normalizedMessage: normalizeMessageTemplate(message),
      raw,
    });
  }

  return {
    entries,
    totalRawLines: lines.length,
    malformedLineCount,
    detectedFormat: 'csv',
  };
}

/**
 * Parses unstructured or semi-structured .log / .txt / JSON-lines files.
 */
export function parseLogContent(content: string, fileName: string): ParseResult {
  const normalizedContent = content.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const rawLines = normalizedContent.split('\n');

  // Remove trailing empty lines while keeping original line numbers accurate
  while (rawLines.length > 0 && rawLines[rawLines.length - 1].trim() === '') {
    rawLines.pop();
  }

  if (rawLines.length === 0) {
    throw new Error('The uploaded file is empty or contains only whitespace.');
  }

  if (rawLines.length > MAX_LINES) {
    rawLines.length = MAX_LINES;
  }

  const ext = fileName.toLowerCase().split('.').pop() ?? 'log';
  if (ext === 'csv') {
    const csvResult = parseCsvLogs(rawLines);
    if (csvResult.entries.length === 0) {
      throw new Error('CSV file contains a header or empty rows with no log entries.');
    }
    return csvResult;
  }

  const entries: ParsedLogEntry[] = [];
  let malformedLineCount = 0;
  let jsonLineCount = 0;

  // Common regex patterns for standard application logs
  const isoPattern =
    /^\[?(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s+(?:\[?([A-Za-z]+)\]?\s+)?(?:\[([A-Za-z0-9_.:/-]+)\]\s+)?(.*)$/;
  const bracketLevelFirstPattern =
    /^\[?(INFO|DEBUG|WARN|WARNING|ERROR|ERR|CRITICAL|CRIT|FATAL|TRACE)\]?\s+\[?(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?Z?)\]?\s+(.*)$/i;
  const syslogPattern =
    /^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+([A-Za-z0-9_.-]+)\s+([A-Za-z0-9_.\-/[\]]+):\s+(.*)$/;

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    if (!raw.trim()) continue;

    // 1. Check JSON Lines
    if (raw.trim().startsWith('{') && raw.trim().endsWith('}')) {
      try {
        const obj = JSON.parse(raw.trim()) as Record<string, unknown>;
        jsonLineCount++;
        const tsVal = String(obj.timestamp ?? obj.time ?? obj.ts ?? obj['@timestamp'] ?? '');
        const lvlVal = String(obj.level ?? obj.severity ?? obj.lvl ?? '');
        const svcVal = String(obj.service ?? obj.component ?? obj.logger ?? obj.app ?? '');
        const msgVal = String(obj.message ?? obj.msg ?? obj.error ?? obj.event ?? raw);
        const ts = parseTimestamp(tsVal || null);
        const level = normalizeLogLevel(lvlVal, msgVal);

        entries.push({
          lineNumber: i + 1,
          timestamp: ts.iso,
          timestampMs: ts.ms,
          level,
          service: extractService(svcVal || undefined, msgVal),
          traceId: String(obj.traceId ?? obj.trace_id ?? obj.requestId ?? '') || extractTraceId(raw),
          message: msgVal,
          normalizedMessage: normalizeMessageTemplate(msgVal),
          raw,
        });
        continue;
      } catch {
        // Fall through to regex parsing
      }
    }

    // 2. Attach stack-trace / indented continuation lines to the previous entry
    if (entries.length > 0 && isContinuationLine(raw)) {
      const prev = entries[entries.length - 1];
      prev.stackTrace = prev.stackTrace ? `${prev.stackTrace}\n${raw}` : raw;
      prev.raw = `${prev.raw}\n${raw}`;
      continue;
    }

    // 3. Bracket level first: [ERROR] 2026-12-21 09:00:00 message
    const lvlFirstMatch = raw.match(bracketLevelFirstPattern);
    if (lvlFirstMatch) {
      const [, rawLvl, rawTs, msg] = lvlFirstMatch;
      const ts = parseTimestamp(rawTs);
      const level = normalizeLogLevel(rawLvl, msg);
      entries.push({
        lineNumber: i + 1,
        timestamp: ts.iso,
        timestampMs: ts.ms,
        level,
        service: extractService(undefined, msg),
        traceId: extractTraceId(raw),
        message: msg.trim(),
        normalizedMessage: normalizeMessageTemplate(msg.trim()),
        raw,
      });
      continue;
    }

    // 4. ISO timestamp first: 2026-12-21T09:00:00Z ERROR [service] message
    const isoMatch = raw.match(isoPattern);
    if (isoMatch) {
      const [, rawTs, maybeLvl, maybeSvc, rest] = isoMatch;
      const ts = parseTimestamp(rawTs);

      // Verify whether group 2 is actually a log level or part of the message
      const validLevels = new Set(['INFO', 'INF', 'DEBUG', 'DBG', 'TRACE', 'WARN', 'WARNING', 'ERR', 'ERROR', 'CRIT', 'CRITICAL', 'FATAL', 'EMERG', 'ALERT', 'PANIC', 'SEVERE']);
      let level: LogLevel;
      let messageBody = rest;
      let serviceHint: string | undefined = maybeSvc;

      if (maybeLvl && validLevels.has(maybeLvl.toUpperCase())) {
        level = normalizeLogLevel(maybeLvl, rest);
      } else {
        messageBody = [maybeLvl, maybeSvc ? `[${maybeSvc}]` : '', rest].filter(Boolean).join(' ');
        serviceHint = undefined;
        level = normalizeLogLevel(undefined, messageBody);
      }

      const cleanMsg = messageBody.replace(/^[-:|]\s*/, '').trim() || raw.trim();
      entries.push({
        lineNumber: i + 1,
        timestamp: ts.iso,
        timestampMs: ts.ms,
        level,
        service: extractService(serviceHint, cleanMsg),
        traceId: extractTraceId(raw),
        message: cleanMsg,
        normalizedMessage: normalizeMessageTemplate(cleanMsg),
        raw,
      });
      continue;
    }

    // 5. Syslog pattern: Dec 21 09:14:20 host service[pid]: message
    const syslogMatch = raw.match(syslogPattern);
    if (syslogMatch) {
      const [, rawTs, , rawSvc, msg] = syslogMatch;
      const ts = parseTimestamp(rawTs);
      const level = normalizeLogLevel(undefined, msg);
      entries.push({
        lineNumber: i + 1,
        timestamp: ts.iso,
        timestampMs: ts.ms,
        level,
        service: extractService(rawSvc.replace(/\[\d+\]$/, ''), msg),
        traceId: extractTraceId(raw),
        message: msg.trim(),
        normalizedMessage: normalizeMessageTemplate(msg.trim()),
        raw,
      });
      continue;
    }

    // 6. Fallback unstructured line
    const fallbackLevelMatch = raw.match(/\b(INFO|DEBUG|WARN|WARNING|ERROR|CRITICAL|CRIT|FATAL)\b/i);
    const level = normalizeLogLevel(fallbackLevelMatch?.[1], raw);
    if (level === 'UNKNOWN' && !/\w{3,}/.test(raw)) {
      malformedLineCount++;
    }
    entries.push({
      lineNumber: i + 1,
      timestamp: null,
      timestampMs: null,
      level,
      service: extractService(undefined, raw),
      traceId: extractTraceId(raw),
      message: raw.trim(),
      normalizedMessage: normalizeMessageTemplate(raw.trim()),
      raw,
    });
  }

  if (entries.length === 0) {
    throw new Error('No parseable log entries were found in the uploaded file.');
  }

  return {
    entries,
    totalRawLines: rawLines.length,
    malformedLineCount,
    detectedFormat: jsonLineCount > entries.length * 0.5 ? 'json-lines' : ext === 'txt' ? 'txt' : 'log',
  };
}
