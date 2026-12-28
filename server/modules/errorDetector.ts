import type {
  DuplicateSummary,
  FormatDetectionResult,
  LogSummaryStats,
  ParsedLogEntry,
  SeverityCategoryCounts,
  SeverityCounts,
  TimeSeriesBucket,
} from '../../src/types/logsense.ts';

function formatDuration(ms: number): string {
  if (ms <= 0) return '< 1s';
  const sec = Math.floor(ms / 1000);
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  const remSec = sec % 60;
  if (min < 60) return `${min}m ${remSec}s`;
  const hrs = Math.floor(min / 60);
  const remMin = min % 60;
  return `${hrs}h ${remMin}m`;
}

function formatBucketLabel(ms: number, useSeconds: boolean, useDate: boolean): string {
  const d = new Date(ms);
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  const ss = String(d.getUTCSeconds()).padStart(2, '0');
  if (useDate) {
    const mon = String(d.getUTCMonth() + 1).padStart(2, '0');
    const day = String(d.getUTCDate()).padStart(2, '0');
    return `${mon}-${day} ${hh}:${mm}`;
  }
  return useSeconds ? `${hh}:${mm}:${ss}` : `${hh}:${mm}`;
}

export interface AnalyzeMetricsExtras {
  formatDetection?: FormatDetectionResult;
  truncatedLineCount?: number;
  isTruncated?: boolean;
  duplicateSummary?: DuplicateSummary;
}

/**
 * Computes severity totals, strict category separation (critical vs error vs warning),
 * missing-field counts, service breakdowns, first failure markers, and adaptive
 * time-series buckets for error trend visualizations.
 */
export function analyzeLogMetrics(
  entries: ParsedLogEntry[],
  totalRawLines: number,
  malformedLineCount: number,
  extras?: AnalyzeMetricsExtras
): {
  summary: LogSummaryStats;
  timeSeries: TimeSeriesBucket[];
} {
  const severityCounts: SeverityCounts = {
    INFO: 0,
    DEBUG: 0,
    WARNING: 0,
    ERROR: 0,
    CRITICAL: 0,
    FATAL: 0,
    UNKNOWN: 0,
  };

  const serviceMap = new Map<string, { count: number; errorCount: number }>();
  let firstFailure: LogSummaryStats['firstFailure'] = null;
  let firstFailureMs: number | null = null;
  let missingServiceCount = 0;
  let missingTimestampCount = 0;
  const timedEntries: Array<ParsedLogEntry & { timestampMs: number }> = [];

  for (const entry of entries) {
    severityCounts[entry.level] += 1;

    if (entry.serviceSource === 'missing' || entry.service === 'unknown') {
      missingServiceCount += 1;
    }
    if (entry.timestampMs === null) {
      missingTimestampCount += 1;
    }

    const svcStats = serviceMap.get(entry.service) ?? { count: 0, errorCount: 0 };
    svcStats.count += 1;
    const isErr = entry.level === 'ERROR' || entry.level === 'CRITICAL' || entry.level === 'FATAL';
    if (isErr) {
      svcStats.errorCount += 1;
      const isEarlier =
        !firstFailure ||
        (entry.timestampMs !== null && firstFailureMs !== null && entry.timestampMs < firstFailureMs);
      if (isEarlier) {
        firstFailure = {
          lineNumber: entry.lineNumber,
          timestamp: entry.timestamp,
          level: entry.level,
          message: entry.message.slice(0, 240),
        };
        firstFailureMs = entry.timestampMs;
      }
    }
    serviceMap.set(entry.service, svcStats);

    if (entry.timestampMs !== null) {
      timedEntries.push(entry as ParsedLogEntry & { timestampMs: number });
    }
  }

  const severityCategories: SeverityCategoryCounts = {
    critical: severityCounts.CRITICAL + severityCounts.FATAL,
    error: severityCounts.ERROR,
    warning: severityCounts.WARNING,
    healthy: severityCounts.INFO + severityCounts.DEBUG,
    unknown: severityCounts.UNKNOWN,
  };

  const totalErrorCount = severityCategories.error + severityCategories.critical;
  const errorRatePercent =
    entries.length > 0 ? Number(((totalErrorCount / entries.length) * 100).toFixed(1)) : 0;

  let start: string | null = null;
  let end: string | null = null;
  let durationLabel = 'Timestamp unavailable';
  const timeSeries: TimeSeriesBucket[] = [];

  if (timedEntries.length > 0) {
    const sorted = [...timedEntries].sort((a, b) => a.timestampMs - b.timestampMs);
    const minMs = sorted[0].timestampMs;
    const maxMs = sorted[sorted.length - 1].timestampMs;
    start = new Date(minMs).toISOString();
    end = new Date(maxMs).toISOString();
    const spanMs = Math.max(1000, maxMs - minMs);
    durationLabel = formatDuration(spanMs);

    const bucketCount = Math.min(20, Math.max(6, Math.ceil(sorted.length / 4)));
    const bucketWidth = Math.max(1000, Math.ceil(spanMs / bucketCount));
    const useSeconds = spanMs < 20 * 60 * 1000;
    const useDate = spanMs > 24 * 60 * 60 * 1000;

    const buckets = new Map<number, TimeSeriesBucket>();
    for (let b = 0; b < bucketCount; b++) {
      const bStart = minMs + b * bucketWidth;
      const bEnd = bStart + bucketWidth;
      buckets.set(b, {
        bucketLabel: formatBucketLabel(bStart, useSeconds, useDate),
        startTime: new Date(bStart).toISOString(),
        endTime: new Date(bEnd).toISOString(),
        totalCount: 0,
        infoCount: 0,
        warningCount: 0,
        errorCount: 0,
        criticalCount: 0,
      });
    }

    for (const item of sorted) {
      const idx = Math.min(bucketCount - 1, Math.floor((item.timestampMs - minMs) / bucketWidth));
      const bucket = buckets.get(idx);
      if (!bucket) continue;
      bucket.totalCount += 1;
      if (item.level === 'INFO' || item.level === 'DEBUG') bucket.infoCount += 1;
      if (item.level === 'WARNING') bucket.warningCount += 1;
      if (item.level === 'ERROR') bucket.errorCount += 1;
      if (item.level === 'CRITICAL' || item.level === 'FATAL') bucket.criticalCount += 1;
    }

    timeSeries.push(...buckets.values());
  } else {
    // Fallback positional buckets by line range when logs lack timestamps
    const bucketCount = Math.min(12, Math.max(1, Math.ceil(entries.length / 10)));
    const chunkSize = Math.ceil(entries.length / bucketCount);
    for (let b = 0; b < bucketCount; b++) {
      const slice = entries.slice(b * chunkSize, (b + 1) * chunkSize);
      if (slice.length === 0) continue;
      const firstLine = slice[0].lineNumber;
      const lastLine = slice[slice.length - 1].lineNumber;
      timeSeries.push({
        bucketLabel: `L${firstLine}-${lastLine}`,
        startTime: `Line ${firstLine}`,
        endTime: `Line ${lastLine}`,
        totalCount: slice.length,
        infoCount: slice.filter((e) => e.level === 'INFO' || e.level === 'DEBUG').length,
        warningCount: slice.filter((e) => e.level === 'WARNING').length,
        errorCount: slice.filter((e) => e.level === 'ERROR').length,
        criticalCount: slice.filter((e) => e.level === 'CRITICAL' || e.level === 'FATAL').length,
      });
    }
  }

  const services = Array.from(serviceMap.entries())
    .map(([name, stats]) => ({ name, count: stats.count, errorCount: stats.errorCount }))
    .sort((a, b) => b.errorCount - a.errorCount || b.count - a.count);

  return {
    summary: {
      totalEntries: entries.length,
      totalRawLines,
      severityCounts,
      severityCategories,
      duplicateSummary: extras?.duplicateSummary,
      formatDetection: extras?.formatDetection,
      errorRatePercent,
      timeRange: { start, end, durationLabel },
      services,
      firstFailure,
      malformedLineCount,
      truncatedLineCount: extras?.truncatedLineCount ?? 0,
      isTruncated: extras?.isTruncated ?? false,
      missingServiceCount,
      missingTimestampCount,
    },
    timeSeries,
  };
}
