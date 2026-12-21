import fs from 'node:fs';
import path from 'node:path';
import type { SampleLogMeta } from '../../src/types/logsense.js';

const SAMPLE_DIR = path.resolve(process.cwd(), 'data', 'sample_logs');

interface SampleDefinition extends Omit<SampleLogMeta, 'lineCount'> {}

const SAMPLE_DEFINITIONS: SampleDefinition[] = [
  {
    id: 'db-connection-failure',
    title: 'Database Connection Pool Exhaustion',
    fileName: '01_database_connection_failure.log',
    category: 'Database',
    description:
      'Slow SQL queries saturate the 20-connection pool, triggering ECONNREFUSED errors, circuit breaker trips, and worker exit.',
  },
  {
    id: 'auth-failure',
    title: 'JWKS Rotation & Auth Failure Surge',
    fileName: '02_authentication_failure.log',
    category: 'Authentication',
    description:
      'Identity provider rotates signing key while API cache stalls, causing a spike in 401/403 JWT signature errors.',
  },
  {
    id: 'memory-overload',
    title: 'Unbounded Export & OOMKill Crash',
    fileName: '03_memory_overload.log',
    category: 'Memory & Runtime',
    description:
      '450k-row unpaginated export spikes GC pause times, exhausts 2 GB heap limit, and triggers kernel OOMKiller exit 137.',
  },
  {
    id: 'api-timeout',
    title: 'Upstream Payment API Timeout Cascade',
    fileName: '04_api_timeout.txt',
    category: 'API & Latency',
    description:
      'Degraded upstream payment latency triggers retry storms, thread pool exhaustion, and widespread 504 Gateway Timeouts.',
  },
  {
    id: 'server-crash',
    title: 'Unhandled Exception & CrashLoopBackOff',
    fileName: '05_server_crash.log',
    category: 'Server Crash',
    description:
      'Missing optional webhook field triggers a TypeError uncaughtException, repeated restarts, and 503 outage.',
  },
  {
    id: 'network-connectivity',
    title: 'Cluster DNS & TLS Connectivity Partition',
    fileName: '06_network_connectivity.csv',
    category: 'Networking (CSV)',
    description:
      'CSV telemetry showing CoreDNS outage, ENOTFOUND errors, ECONNRESET sockets, and expired TLS certificate failures.',
  },
];

export function listSampleLogs(): SampleLogMeta[] {
  return SAMPLE_DEFINITIONS.map((def) => {
    const resolved = path.resolve(SAMPLE_DIR, def.fileName);
    let lineCount = 0;
    if (resolved.startsWith(SAMPLE_DIR + path.sep) && fs.existsSync(resolved)) {
      const content = fs.readFileSync(resolved, 'utf8');
      lineCount = content.split('\n').filter((l) => l.trim().length > 0).length;
    }
    return {
      ...def,
      lineCount,
    };
  });
}

export function readSampleLogContent(
  sampleId: string
): { meta: SampleDefinition; content: string; sizeBytes: number } | null {
  const def = SAMPLE_DEFINITIONS.find((s) => s.id === sampleId);
  if (!def) return null;

  const resolved = path.resolve(SAMPLE_DIR, def.fileName);
  if (!resolved.startsWith(SAMPLE_DIR + path.sep) || !fs.existsSync(resolved)) {
    return null;
  }

  const buf = fs.readFileSync(resolved);
  return {
    meta: def,
    content: buf.toString('utf8'),
    sizeBytes: buf.byteLength,
  };
}
