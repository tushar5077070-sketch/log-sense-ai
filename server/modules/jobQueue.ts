import crypto from 'node:crypto';
import type { AnalysisStageId } from '../../src/types/logsense.ts';

export type JobStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'completed_with_fallback'
  | 'failed'
  | 'cancelled';

export interface JobProgressSnapshot {
  stage: AnalysisStageId | 'queued';
  stageIndex: number;
  totalStages: number;
  label: string;
  detail: string;
  linesProcessed?: number;
  entriesParsed?: number;
  bytesProcessed?: number;
  totalBytes?: number;
  stageDurationsMs: Partial<Record<AnalysisStageId, number>>;
}

export interface AnalysisJobPublic {
  id: string;
  kind: 'analyze' | 'reanalyze';
  sourceName: string;
  status: JobStatus;
  queuePosition: number;
  createdAt: string;
  startedAt: string | null;
  completedAt: string | null;
  elapsedMs: number;
  progress: JobProgressSnapshot;
  investigationId: string | null;
  aiFallbackUsed: boolean;
  notice?: string;
  error?: string;
}

export interface JobReporter {
  signal: AbortSignal;
  stage: (
    stageId: AnalysisStageId,
    label: string,
    detail: string,
    counters?: {
      linesProcessed?: number;
      entriesParsed?: number;
      bytesProcessed?: number;
      totalBytes?: number;
    }
  ) => void;
  counters: (counters: {
    linesProcessed?: number;
    entriesParsed?: number;
    bytesProcessed?: number;
    totalBytes?: number;
    detail?: string;
  }) => void;
}

export interface JobResult {
  investigationId: string;
  aiFallbackUsed?: boolean;
  notice?: string;
}

interface InternalJob {
  id: string;
  ownerId: string;
  orgId: string;
  kind: 'analyze' | 'reanalyze';
  sourceName: string;
  status: JobStatus;
  createdAt: string;
  startedAt: string | null;
  completedAt: string | null;
  createdAtMs: number;
  startedAtMs: number | null;
  completedAtMs: number | null;
  currentStageStartedMs: number | null;
  progress: JobProgressSnapshot;
  investigationId: string | null;
  aiFallbackUsed: boolean;
  notice?: string;
  error?: string;
  controller: AbortController;
  runner: (reporter: JobReporter) => Promise<JobResult>;
  cleanup?: () => Promise<void> | void;
}

export class JobQueueFullError extends Error {
  constructor(message = 'Analysis queue is temporarily full. Please retry shortly.') {
    super(message);
    this.name = 'JobQueueFullError';
  }
}

const STAGE_ORDER: AnalysisStageId[] = [
  'reading',
  'parsing',
  'patterns',
  'correlating',
  'root-cause',
  'recommendations',
];

export interface JobQueueOptions {
  maxConcurrent?: number;
  maxQueueSize?: number;
  completedTtlMs?: number;
  maxStoredJobs?: number;
}

/**
 * Bounded in-process asynchronous job queue for long-running log analyses.
 * Keeps concurrency capped, tracks real stage durations & line/byte counters,
 * scopes access strictly by (ownerId, orgId), supports cancellation, and avoids
 * hoarding full investigation payloads in memory once saved to SQLite.
 */
export class AnalysisJobQueue {
  private readonly maxConcurrent: number;
  private readonly maxQueueSize: number;
  private readonly completedTtlMs: number;
  private readonly maxStoredJobs: number;

  private readonly jobs = new Map<string, InternalJob>();
  private readonly pendingIds: string[] = [];
  private activeCount = 0;
  private accepting = true;
  private totalEnqueued = 0;
  private totalCompleted = 0;
  private totalFailed = 0;
  private totalCancelled = 0;
  private totalFallbacks = 0;
  private drainResolvers: Array<() => void> = [];
  private cleanupTimer: ReturnType<typeof setInterval>;

  constructor(options: JobQueueOptions = {}) {
    this.maxConcurrent = Math.max(1, options.maxConcurrent ?? (Number(process.env.MAX_CONCURRENT_JOBS) || 3));
    this.maxQueueSize = Math.max(1, options.maxQueueSize ?? (Number(process.env.MAX_QUEUED_JOBS) || 25));
    this.completedTtlMs = options.completedTtlMs ?? 15 * 60_000;
    this.maxStoredJobs = options.maxStoredJobs ?? 200;

    this.cleanupTimer = setInterval(() => this.pruneExpired(), 60_000);
    if (typeof this.cleanupTimer.unref === 'function') {
      this.cleanupTimer.unref();
    }
  }

  enqueue(params: {
    ownerId: string;
    orgId: string;
    kind: 'analyze' | 'reanalyze';
    sourceName: string;
    totalBytes?: number;
    runner: (reporter: JobReporter) => Promise<JobResult>;
    cleanup?: () => Promise<void> | void;
  }): AnalysisJobPublic {
    if (!this.accepting) {
      throw new JobQueueFullError('Server is shutting down and not accepting new analysis jobs.');
    }
    if (this.pendingIds.length >= this.maxQueueSize) {
      throw new JobQueueFullError(
        `Analysis queue is full (${this.pendingIds.length} waiting). Please retry in a few seconds.`
      );
    }

    this.pruneExpired();
    const id = crypto.randomUUID();
    const now = Date.now();
    const job: InternalJob = {
      id,
      ownerId: params.ownerId,
      orgId: params.orgId,
      kind: params.kind,
      sourceName: params.sourceName,
      status: 'queued',
      createdAt: new Date(now).toISOString(),
      startedAt: null,
      completedAt: null,
      createdAtMs: now,
      startedAtMs: null,
      completedAtMs: null,
      currentStageStartedMs: null,
      progress: {
        stage: 'queued',
        stageIndex: 0,
        totalStages: STAGE_ORDER.length,
        label: 'Queued for processing',
        detail: 'Waiting for an available analysis worker',
        ...(params.totalBytes !== undefined ? { totalBytes: params.totalBytes, bytesProcessed: 0 } : {}),
        stageDurationsMs: {},
      },
      investigationId: null,
      aiFallbackUsed: false,
      controller: new AbortController(),
      runner: params.runner,
      cleanup: params.cleanup,
    };

    this.jobs.set(id, job);
    this.pendingIds.push(id);
    this.totalEnqueued += 1;
    this.evictOldCompleted();
    this.pump();
    return this.toPublic(job);
  }

  getJob(jobId: string, ownerId: string, orgId: string): AnalysisJobPublic | null {
    const job = this.jobs.get(jobId);
    if (!job || job.ownerId !== ownerId || job.orgId !== orgId) return null;
    return this.toPublic(job);
  }

  listJobs(ownerId: string, orgId: string): AnalysisJobPublic[] {
    const out: AnalysisJobPublic[] = [];
    for (const job of this.jobs.values()) {
      if (job.ownerId === ownerId && job.orgId === orgId) {
        out.push(this.toPublic(job));
      }
    }
    return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, 25);
  }

  cancelJob(jobId: string, ownerId: string, orgId: string): AnalysisJobPublic | null {
    const job = this.jobs.get(jobId);
    if (!job || job.ownerId !== ownerId || job.orgId !== orgId) return null;

    if (job.status === 'queued') {
      const idx = this.pendingIds.indexOf(jobId);
      if (idx !== -1) this.pendingIds.splice(idx, 1);
      job.status = 'cancelled';
      job.completedAtMs = Date.now();
      job.completedAt = new Date(job.completedAtMs).toISOString();
      job.progress.label = 'Cancelled';
      job.progress.detail = 'Job cancelled before processing started.';
      job.controller.abort(new Error('Job cancelled by user.'));
      this.totalCancelled += 1;
      void Promise.resolve(job.cleanup?.()).catch(() => {});
      job.cleanup = undefined;
      return this.toPublic(job);
    }

    if (job.status === 'running') {
      job.progress.detail = 'Cancellation requested — stopping after current step...';
      job.controller.abort(new Error('Job cancelled by user.'));
      return this.toPublic(job);
    }

    return this.toPublic(job);
  }

  stats() {
    return {
      maxConcurrent: this.maxConcurrent,
      maxQueueSize: this.maxQueueSize,
      active: this.activeCount,
      queued: this.pendingIds.length,
      stored: this.jobs.size,
      totalEnqueued: this.totalEnqueued,
      totalCompleted: this.totalCompleted,
      totalFailed: this.totalFailed,
      totalCancelled: this.totalCancelled,
      totalFallbacks: this.totalFallbacks,
      accepting: this.accepting,
    };
  }

  async drain(timeoutMs = 10_000): Promise<void> {
    this.accepting = false;
    // Cancel queued jobs so shutdown finishes promptly
    while (this.pendingIds.length > 0) {
      const nextId = this.pendingIds.shift()!;
      const job = this.jobs.get(nextId);
      if (!job) continue;
      job.status = 'cancelled';
      job.completedAtMs = Date.now();
      job.completedAt = new Date(job.completedAtMs).toISOString();
      job.controller.abort(new Error('Server shutting down.'));
      this.totalCancelled += 1;
      await Promise.resolve(job.cleanup?.()).catch(() => {});
      job.cleanup = undefined;
    }

    if (this.activeCount === 0) return;

    await Promise.race([
      new Promise<void>((resolve) => {
        this.drainResolvers.push(resolve);
      }),
      new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();
      }),
    ]);
  }

  dispose(): void {
    clearInterval(this.cleanupTimer);
  }

  private pump(): void {
    while (this.activeCount < this.maxConcurrent && this.pendingIds.length > 0) {
      const nextId = this.pendingIds.shift()!;
      const job = this.jobs.get(nextId);
      if (!job || job.status !== 'queued') continue;
      this.runJob(job);
    }
    if (this.activeCount === 0 && this.pendingIds.length === 0 && this.drainResolvers.length > 0) {
      const resolvers = this.drainResolvers.splice(0);
      for (const r of resolvers) r();
    }
  }

  private runJob(job: InternalJob): void {
    this.activeCount += 1;
    job.status = 'running';
    job.startedAtMs = Date.now();
    job.startedAt = new Date(job.startedAtMs).toISOString();
    job.currentStageStartedMs = job.startedAtMs;

    const reporter: JobReporter = {
      signal: job.controller.signal,
      stage: (stageId, label, detail, counters) => {
        const now = Date.now();
        const prevStage = job.progress.stage;
        if (prevStage !== 'queued' && prevStage !== stageId && job.currentStageStartedMs !== null) {
          job.progress.stageDurationsMs[prevStage] = Math.max(
            0,
            now - job.currentStageStartedMs
          );
        }
        job.currentStageStartedMs = now;
        const stageIdx = Math.max(1, STAGE_ORDER.indexOf(stageId) + 1);
        job.progress.stage = stageId;
        job.progress.stageIndex = stageIdx;
        job.progress.label = label;
        job.progress.detail = detail;
        if (counters) {
          if (counters.linesProcessed !== undefined) job.progress.linesProcessed = counters.linesProcessed;
          if (counters.entriesParsed !== undefined) job.progress.entriesParsed = counters.entriesParsed;
          if (counters.bytesProcessed !== undefined) job.progress.bytesProcessed = counters.bytesProcessed;
          if (counters.totalBytes !== undefined) job.progress.totalBytes = counters.totalBytes;
        }
      },
      counters: (counters) => {
        if (counters.linesProcessed !== undefined) job.progress.linesProcessed = counters.linesProcessed;
        if (counters.entriesParsed !== undefined) job.progress.entriesParsed = counters.entriesParsed;
        if (counters.bytesProcessed !== undefined) job.progress.bytesProcessed = counters.bytesProcessed;
        if (counters.totalBytes !== undefined) job.progress.totalBytes = counters.totalBytes;
        if (counters.detail !== undefined) job.progress.detail = counters.detail;
      },
    };

    void (async () => {
      try {
        const result = await job.runner(reporter);
        const now = Date.now();
        const curStage = job.progress.stage;
        if (curStage !== 'queued' && job.currentStageStartedMs !== null) {
          job.progress.stageDurationsMs[curStage] = Math.max(0, now - job.currentStageStartedMs);
        }
        job.completedAtMs = now;
        job.completedAt = new Date(now).toISOString();
        job.investigationId = result.investigationId;
        job.aiFallbackUsed = Boolean(result.aiFallbackUsed);
        job.notice = result.notice;
        if (job.controller.signal.aborted) {
          job.status = 'cancelled';
          this.totalCancelled += 1;
        } else if (result.aiFallbackUsed) {
          job.status = 'completed_with_fallback';
          job.progress.label = 'Complete (local fallback)';
          job.progress.detail = result.notice ?? 'Saved with deterministic local rule engine.';
          this.totalCompleted += 1;
          this.totalFallbacks += 1;
        } else {
          job.status = 'completed';
          job.progress.stage = 'recommendations';
          job.progress.stageIndex = STAGE_ORDER.length;
          job.progress.label = 'Complete';
          job.progress.detail = 'Investigation saved and ready.';
          this.totalCompleted += 1;
        }
      } catch (err) {
        const now = Date.now();
        job.completedAtMs = now;
        job.completedAt = new Date(now).toISOString();
        if (job.controller.signal.aborted) {
          job.status = 'cancelled';
          job.progress.label = 'Cancelled';
          job.progress.detail = 'Analysis cancelled.';
          this.totalCancelled += 1;
        } else {
          job.status = 'failed';
          job.progress.label = 'Failed';
          job.error = err instanceof Error ? err.message : 'Analysis failed unexpectedly.';
          job.progress.detail = job.error;
          this.totalFailed += 1;
        }
      } finally {
        await Promise.resolve(job.cleanup?.()).catch(() => {});
        job.cleanup = undefined;
        // Release runner closure so any captured buffers/objects can be GC'd promptly
        job.runner = async () => ({ investigationId: job.investigationId ?? '' });
        this.activeCount = Math.max(0, this.activeCount - 1);
        this.pump();
      }
    })();
  }

  private toPublic(job: InternalJob): AnalysisJobPublic {
    const queueIdx = job.status === 'queued' ? this.pendingIds.indexOf(job.id) : -1;
    const endMs = job.completedAtMs ?? Date.now();
    return {
      id: job.id,
      kind: job.kind,
      sourceName: job.sourceName,
      status: job.status,
      queuePosition: queueIdx >= 0 ? queueIdx + 1 : 0,
      createdAt: job.createdAt,
      startedAt: job.startedAt,
      completedAt: job.completedAt,
      elapsedMs: Math.max(0, endMs - job.createdAtMs),
      progress: {
        ...job.progress,
        stageDurationsMs: { ...job.progress.stageDurationsMs },
      },
      investigationId: job.investigationId,
      aiFallbackUsed: job.aiFallbackUsed,
      ...(job.notice ? { notice: job.notice } : {}),
      ...(job.error ? { error: job.error } : {}),
    };
  }

  private pruneExpired(): void {
    const cutoff = Date.now() - this.completedTtlMs;
    for (const [id, job] of this.jobs.entries()) {
      const isTerminal =
        job.status === 'completed' ||
        job.status === 'completed_with_fallback' ||
        job.status === 'failed' ||
        job.status === 'cancelled';
      if (isTerminal && job.completedAtMs !== null && job.completedAtMs < cutoff) {
        this.jobs.delete(id);
      }
    }
  }

  private evictOldCompleted(): void {
    if (this.jobs.size <= this.maxStoredJobs) return;
    for (const [id, job] of this.jobs.entries()) {
      if (this.jobs.size <= this.maxStoredJobs) break;
      if (job.status !== 'queued' && job.status !== 'running') {
        this.jobs.delete(id);
      }
    }
  }
}
