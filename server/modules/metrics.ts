import { monitorEventLoopDelay, type IntervalHistogram } from 'node:perf_hooks';

export interface LatencySummary {
  count: number;
  avgMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  maxMs: number;
}

class RollingSamples {
  private readonly samples: number[] = [];
  private cursor = 0;
  private readonly capacity: number;

  constructor(capacity = 500) {
    this.capacity = capacity;
  }

  record(ms: number): void {
    if (!Number.isFinite(ms) || ms < 0) return;
    if (this.samples.length < this.capacity) {
      this.samples.push(ms);
    } else {
      this.samples[this.cursor] = ms;
      this.cursor = (this.cursor + 1) % this.capacity;
    }
  }

  summarize(): LatencySummary {
    if (this.samples.length === 0) {
      return { count: 0, avgMs: 0, p50Ms: 0, p95Ms: 0, p99Ms: 0, maxMs: 0 };
    }
    const sorted = [...this.samples].sort((a, b) => a - b);
    const sum = sorted.reduce((acc, v) => acc + v, 0);
    const pick = (p: number) => sorted[Math.min(sorted.length - 1, Math.floor(p * (sorted.length - 1)))];
    return {
      count: sorted.length,
      avgMs: Number((sum / sorted.length).toFixed(2)),
      p50Ms: Number(pick(0.5).toFixed(2)),
      p95Ms: Number(pick(0.95).toFixed(2)),
      p99Ms: Number(pick(0.99).toFixed(2)),
      maxMs: Number(sorted[sorted.length - 1].toFixed(2)),
    };
  }

  reset(): void {
    this.samples.length = 0;
    this.cursor = 0;
  }
}

export interface CircuitBreakerSnapshot {
  state: 'closed' | 'open' | 'half-open';
  consecutiveFailures: number;
  openUntilIso: string | null;
  lastErrorKind: string | null;
}

/**
 * Minimal in-process circuit breaker protecting outbound AI calls from
 * cascading latency when upstream providers experience outages or rate limits.
 */
export class CircuitBreaker {
  private state: 'closed' | 'open' | 'half-open' = 'closed';
  private consecutiveFailures = 0;
  private openUntilMs = 0;
  private lastErrorKind: string | null = null;
  private readonly failureThreshold: number;
  private readonly cooldownMs: number;

  constructor(options: { failureThreshold?: number; cooldownMs?: number } = {}) {
    this.failureThreshold = options.failureThreshold ?? 3;
    this.cooldownMs = options.cooldownMs ?? 30_000;
  }

  canExecute(nowMs = Date.now()): boolean {
    if (this.state === 'closed') return true;
    if (this.state === 'open' && nowMs >= this.openUntilMs) {
      this.state = 'half-open';
      return true;
    }
    return false;
  }

  recordSuccess(): void {
    this.state = 'closed';
    this.consecutiveFailures = 0;
    this.openUntilMs = 0;
    this.lastErrorKind = null;
  }

  recordFailure(kind: string, nowMs = Date.now()): void {
    this.lastErrorKind = kind;
    this.consecutiveFailures += 1;
    if (this.state === 'half-open' || this.consecutiveFailures >= this.failureThreshold) {
      this.state = 'open';
      this.openUntilMs = nowMs + this.cooldownMs;
    }
  }

  snapshot(nowMs = Date.now()): CircuitBreakerSnapshot {
    if (this.state === 'open' && nowMs >= this.openUntilMs) {
      return {
        state: 'half-open',
        consecutiveFailures: this.consecutiveFailures,
        openUntilIso: null,
        lastErrorKind: this.lastErrorKind,
      };
    }
    return {
      state: this.state,
      consecutiveFailures: this.consecutiveFailures,
      openUntilIso: this.state === 'open' ? new Date(this.openUntilMs).toISOString() : null,
      lastErrorKind: this.lastErrorKind,
    };
  }

  reset(): void {
    this.state = 'closed';
    this.consecutiveFailures = 0;
    this.openUntilMs = 0;
    this.lastErrorKind = null;
  }
}

export class Semaphore {
  private active = 0;
  private readonly waiters: Array<() => void> = [];
  private readonly maxConcurrent: number;

  constructor(maxConcurrent: number) {
    this.maxConcurrent = Math.max(1, maxConcurrent);
  }

  get activeCount(): number {
    return this.active;
  }

  get waitingCount(): number {
    return this.waiters.length;
  }

  async acquire(): Promise<() => void> {
    if (this.active < this.maxConcurrent) {
      this.active += 1;
      let released = false;
      return () => {
        if (released) return;
        released = true;
        this.release();
      };
    }
    return new Promise<() => void>((resolve) => {
      this.waiters.push(() => {
        this.active += 1;
        let released = false;
        resolve(() => {
          if (released) return;
          released = true;
          this.release();
        });
      });
    });
  }

  private release(): void {
    this.active = Math.max(0, this.active - 1);
    const next = this.waiters.shift();
    if (next) next();
  }
}

class RuntimeMetrics {
  private readonly startedAt = Date.now();
  private httpRequestsTotal = 0;
  private httpErrors4xx = 0;
  private httpErrors5xx = 0;
  private readonly httpLatency = new RollingSamples(600);
  private readonly analysisDuration = new RollingSamples(200);
  private readonly aiLatency = new RollingSamples(200);
  private aiRequestsTotal = 0;
  private aiFailuresTotal = 0;
  private aiFallbacksTotal = 0;
  private elDelay: IntervalHistogram | null = null;

  constructor() {
    try {
      this.elDelay = monitorEventLoopDelay({ resolution: 20 });
      this.elDelay.enable();
    } catch {
      this.elDelay = null;
    }
  }

  recordHttp(statusCode: number, durationMs: number): void {
    this.httpRequestsTotal += 1;
    if (statusCode >= 500) this.httpErrors5xx += 1;
    else if (statusCode >= 400) this.httpErrors4xx += 1;
    this.httpLatency.record(durationMs);
  }

  recordAnalysisDuration(durationMs: number): void {
    this.analysisDuration.record(durationMs);
  }

  recordAiCall(durationMs: number, outcome: 'success' | 'failure' | 'fallback'): void {
    this.aiRequestsTotal += 1;
    this.aiLatency.record(durationMs);
    if (outcome === 'failure') this.aiFailuresTotal += 1;
    if (outcome === 'fallback') this.aiFallbacksTotal += 1;
  }

  snapshot(extra?: {
    jobs?: Record<string, unknown>;
    aiCircuit?: CircuitBreakerSnapshot;
    aiConcurrency?: { active: number; waiting: number };
    db?: Record<string, unknown>;
  }) {
    const mem = process.memoryUsage();
    const toMb = (bytes: number) => Number((bytes / (1024 * 1024)).toFixed(2));
    const elMeanMs = this.elDelay ? Number((this.elDelay.mean / 1e6).toFixed(2)) : 0;
    const elP95Ms = this.elDelay ? Number((this.elDelay.percentile(95) / 1e6).toFixed(2)) : 0;
    const elMaxMs = this.elDelay ? Number((this.elDelay.max / 1e6).toFixed(2)) : 0;

    return {
      uptimeSeconds: Math.floor((Date.now() - this.startedAt) / 1000),
      memoryMb: {
        rss: toMb(mem.rss),
        heapUsed: toMb(mem.heapUsed),
        heapTotal: toMb(mem.heapTotal),
        external: toMb(mem.external),
      },
      eventLoopDelayMs: {
        mean: elMeanMs,
        p95: elP95Ms,
        max: elMaxMs,
      },
      http: {
        requestsTotal: this.httpRequestsTotal,
        errors4xx: this.httpErrors4xx,
        errors5xx: this.httpErrors5xx,
        latency: this.httpLatency.summarize(),
      },
      analysis: {
        duration: this.analysisDuration.summarize(),
      },
      ai: {
        requestsTotal: this.aiRequestsTotal,
        failuresTotal: this.aiFailuresTotal,
        fallbacksTotal: this.aiFallbacksTotal,
        latency: this.aiLatency.summarize(),
        ...(extra?.aiCircuit ? { circuitBreaker: extra.aiCircuit } : {}),
        ...(extra?.aiConcurrency ? { concurrency: extra.aiConcurrency } : {}),
      },
      ...(extra?.jobs ? { jobs: extra.jobs } : {}),
      ...(extra?.db ? { database: extra.db } : {}),
    };
  }

  stop(): void {
    try {
      this.elDelay?.disable();
    } catch {
      // ignore
    }
  }
}

export const metrics = new RuntimeMetrics();
