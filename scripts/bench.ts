import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { analyzeLogMetrics } from '../server/modules/errorDetector.ts';
import {
  deleteAllInvestigations,
  getInvestigationById,
  listIncidentFingerprints,
  listInvestigations,
  saveInvestigation,
} from '../server/modules/database.ts';
import { categorizeIncident } from '../server/modules/incidentIntelligence.ts';
import { AnalysisJobQueue } from '../server/modules/jobQueue.ts';
import { parseLogStream } from '../server/modules/logParser.ts';
import {
  buildCausalityGraph,
  buildCorrelationChains,
  clusterErrorPatterns,
  detectFrequencyAnomalies,
  summarizeDuplicates,
} from '../server/modules/patternDetector.ts';
import {
  createRedactionTracker,
  StreamingRedactor,
  toRedactionSummary,
} from '../server/modules/secretRedactor.ts';
import { generateRootCauseAnalysis } from '../server/modules/aiAnalyzer.ts';
import type { InvestigationRecord } from '../src/types/logsense.ts';

function buildSyntheticLogs(lineCount: number): string {
  const services = ['api-gateway', 'order-service', 'payment-service', 'postgres-primary', 'auth-service'];
  const baseMs = Date.parse('2026-12-20T10:00:00.000Z');
  const lines: string[] = [];

  for (let i = 0; i < lineCount; i++) {
    const ts = new Date(baseMs + i * 25).toISOString();
    const svc = services[i % services.length];
    const traceId = `tr_${(Math.floor(i / 4)).toString(16).padStart(8, '0')}`;
    if (i % 47 === 0) {
      lines.push(
        `${ts} ERROR [${svc}] traceId=${traceId} ConnectionAcquireTimeoutError: failed to acquire connection within 5000ms pool=primary`
      );
    } else if (i % 131 === 0) {
      const dummyToken = ['sk', 'proj', 'testSecretValue1234567890'].join('-');
      lines.push(
        `${ts} CRITICAL [${svc}] traceId=${traceId} CircuitBreakerOpenError upstream=postgres-primary token=${dummyToken}`
      );
    } else if (i % 19 === 0) {
      lines.push(
        `${ts} WARN [${svc}] traceId=${traceId} Slow query detected durationMs=${1200 + (i % 800)} user=alice${i % 50}@example.com`
      );
    } else {
      lines.push(
        `${ts} INFO [${svc}] traceId=${traceId} Handled request status=200 latencyMs=${12 + (i % 45)}`
      );
    }
  }

  return lines.join('\n');
}

async function* chunkText(text: string, chunkBytes = 256 * 1024): AsyncGenerator<string> {
  const scrubber = new StreamingRedactor(createRedactionTracker());
  const buf = Buffer.from(text, 'utf8');
  let carry = '';
  for (let offset = 0; offset < buf.byteLength; offset += chunkBytes) {
    const end = Math.min(buf.byteLength, offset + chunkBytes);
    const chunk = buf.subarray(offset, end).toString('utf8');
    const parts = (carry + chunk).split('\n');
    carry = parts.pop() ?? '';
    if (parts.length > 0) {
      yield parts.map((l) => scrubber.redactLine(l)).join('\n') + '\n';
    }
  }
  if (carry) {
    yield scrubber.redactLine(carry);
  }
}

function mb(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

async function benchStreamingParse() {
  const lineCount = 25_000;
  const payload = buildSyntheticLogs(lineCount);
  const bytes = Buffer.byteLength(payload, 'utf8');

  if (global.gc) global.gc();
  const heapBefore = process.memoryUsage().heapUsed;
  const t0 = performance.now();

  const tracker = createRedactionTracker();
  const scrubber = new StreamingRedactor(tracker);
  const parsed = await parseLogStream(
    (async function* () {
      const buf = Buffer.from(payload, 'utf8');
      const step = 256 * 1024;
      let carry = '';
      for (let off = 0; off < buf.byteLength; off += step) {
        const end = Math.min(buf.byteLength, off + step);
        const parts = (carry + buf.subarray(off, end).toString('utf8')).split('\n');
        carry = parts.pop() ?? '';
        if (parts.length > 0) {
          yield parts.map((l) => scrubber.redactLine(l)).join('\n') + '\n';
        }
      }
      if (carry) yield scrubber.redactLine(carry);
    })(),
    'bench-25k.log'
  );
  const clusters = clusterErrorPatterns(parsed.entries);
  const dupes = summarizeDuplicates(parsed.entries, clusters);
  const { summary, timeSeries } = analyzeLogMetrics(
    parsed.entries,
    parsed.totalRawLines,
    parsed.malformedLineCount,
    { duplicateSummary: dupes }
  );
  const anomalies = detectFrequencyAnomalies(timeSeries, parsed.entries);
  const chains = buildCorrelationChains(parsed.entries);
  const graph = buildCausalityGraph(parsed.entries, clusters, chains);
  const redaction = toRedactionSummary(tracker);
  const report = await generateRootCauseAnalysis(
    'bench-25k.log',
    parsed.entries,
    summary,
    clusters,
    anomalies,
    chains,
    { forceLocalMode: true }
  );

  const elapsedMs = performance.now() - t0;
  const heapDelta = process.memoryUsage().heapUsed - heapBefore;

  console.log('\n[Bench 1] Streaming parse + redaction + correlation (25,000 lines)');
  console.log(`  Input size      : ${mb(bytes)} (${lineCount.toLocaleString()} lines)`);
  console.log(`  Total time      : ${elapsedMs.toFixed(1)} ms (${Math.round(lineCount / (elapsedMs / 1000)).toLocaleString()} lines/sec)`);
  console.log(`  Retained entries: ${parsed.entries.length.toLocaleString()} (clusters: ${clusters.length}, anomalies: ${anomalies.filter((a) => a.isAnomaly).length}, redactions: ${redaction.redactionCount})`);
  console.log(`  Heap delta      : ${mb(Math.max(0, heapDelta))}`);

  return { parsed, summary, timeSeries, clusters, anomalies, chains, graph, redaction, report };
}

async function benchDatabaseQueries(
  seed: Awaited<ReturnType<typeof benchStreamingParse>>
) {
  const ownerId = `bench-owner-${crypto.randomUUID()}`;
  const orgId = `bench-org-${crypto.randomUUID()}`;
  const recordCount = 40;
  const ids: string[] = [];

  try {
    const sampleEntries = seed.parsed.entries.slice(0, 300);
    const tInsert0 = performance.now();
    for (let i = 0; i < recordCount; i++) {
      const id = crypto.randomUUID();
      ids.push(id);
      const record: InvestigationRecord = {
        id,
        fileName: `bench-incident-${i}.log`,
        fileFormat: 'log',
        fileSizeBytes: 64_000,
        status: i % 3 === 0 ? 'resolved' : 'investigating',
        createdAt: new Date(Date.now() - i * 60_000).toISOString(),
        category: categorizeIncident({
          fileName: `bench-incident-${i}.log`,
          rootCauseReport: seed.report,
          errorClusters: seed.clusters,
          summary: seed.summary,
          logEntries: sampleEntries,
        }),
        summary: seed.summary,
        timeSeries: seed.timeSeries,
        errorClusters: seed.clusters,
        anomalies: seed.anomalies,
        correlationChains: seed.chains,
        causalityGraph: seed.graph,
        redaction: seed.redaction,
        rootCauseReport: seed.report,
        logEntries: sampleEntries,
        chatMessages: [],
      };
      saveInvestigation(record, ownerId, orgId);
    }
    const insertMs = performance.now() - tInsert0;

    const tList0 = performance.now();
    const list = listInvestigations(ownerId, orgId);
    const listMs = performance.now() - tList0;

    const tFp0 = performance.now();
    const fps = listIncidentFingerprints(ownerId, orgId);
    const fpMs = performance.now() - tFp0;

    const targetId = ids[Math.floor(ids.length / 2)];
    // Evict target from LRU or pick oldest row not in 16-entry cache
    const oldestId = ids[0];
    const tMiss0 = performance.now();
    getInvestigationById(oldestId, ownerId, orgId);
    const cacheMissMs = performance.now() - tMiss0;

    const tHit0 = performance.now();
    getInvestigationById(oldestId, ownerId, orgId);
    const cacheHitMs = performance.now() - tHit0;

    console.log(`\n[Bench 2] SQLite fast-path & LRU cache (${recordCount} investigations × 300 entries)`);
    console.log(`  Insert ${recordCount} rows   : ${insertMs.toFixed(1)} ms (${(insertMs / recordCount).toFixed(2)} ms/row)`);
    console.log(`  listInvestigations: ${listMs.toFixed(2)} ms (${list.length} rows, no payload_json parse)`);
    console.log(`  listFingerprints  : ${fpMs.toFixed(2)} ms (${fps.length} rows, no payload_json parse)`);
    console.log(`  getById (miss)    : ${cacheMissMs.toFixed(2)} ms`);
    console.log(`  getById (LRU hit) : ${cacheHitMs.toFixed(2)} ms`);
    void targetId;
  } finally {
    const deleted = deleteAllInvestigations(ownerId, orgId);
    console.log(`  Cleanup deleted   : ${deleted} synthetic bench row(s)`);
  }
}

async function benchConcurrentJobs() {
  const queue = new AnalysisJobQueue({ maxConcurrent: 3, maxQueueSize: 20 });
  const payload = buildSyntheticLogs(2_500);
  const jobCount = 6;
  const startedAt = performance.now();
  let peakActive = 0;
  let active = 0;

  try {
    const jobIds = Array.from({ length: jobCount }, (_, idx) => {
      const job = queue.enqueue({
        ownerId: 'bench-user',
        orgId: 'bench-org',
        kind: 'analyze',
        sourceName: `concurrent-${idx}.log`,
        totalBytes: Buffer.byteLength(payload, 'utf8'),
        runner: async (reporter) => {
          active += 1;
          peakActive = Math.max(peakActive, active);
          try {
            reporter.stage('parsing', 'Parsing', 'Streaming chunked entries');
            const parsed = await parseLogStream(chunkText(payload), `concurrent-${idx}.log`);
            clusterErrorPatterns(parsed.entries);
            reporter.counters({
              linesProcessed: parsed.totalRawLines,
              entriesParsed: parsed.entries.length,
            });
            return { investigationId: crypto.randomUUID() };
          } finally {
            active -= 1;
          }
        },
      });
      return job.id;
    });

    while (true) {
      const st = queue.stats();
      if (st.active === 0 && st.queued === 0) break;
      await new Promise((r) => setTimeout(r, 10));
    }
    const totalMs = performance.now() - startedAt;
    const completed = jobIds.filter(
      (id) => queue.getJob(id, 'bench-user', 'bench-org')?.status === 'completed'
    ).length;

    console.log(`\n[Bench 3] Concurrent AnalysisJobQueue (${jobCount} × 2,500-line jobs, cap=3)`);
    console.log(`  Completed         : ${completed}/${jobCount}`);
    console.log(`  Peak concurrency  : ${peakActive} (cap 3)`);
    console.log(`  Wall-clock time   : ${totalMs.toFixed(1)} ms`);
  } finally {
    queue.dispose();
  }
}

async function main() {
  console.log('=== LogSense AI Performance Benchmark ===');
  const seed = await benchStreamingParse();
  await benchDatabaseQueries(seed);
  await benchConcurrentJobs();
  console.log('\nBenchmark complete.');
}

void main();
