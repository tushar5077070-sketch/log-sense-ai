import { useEffect, useState } from 'react';
import { Check, Clock, Loader2, X } from 'lucide-react';
import type { AnalysisStageId, JobStatus } from '../types/logsense';

export interface PipelineProgressState {
  jobId?: string;
  status?: JobStatus;
  queuePosition?: number;
  activeStage: AnalysisStageId | 'queued';
  completedStages: AnalysisStageId[];
  stageIndex: number;
  totalStages: number;
  detail: string;
  sourceName: string;
  linesProcessed?: number;
  entriesParsed?: number;
  bytesProcessed?: number;
  totalBytes?: number;
  stageDurationsMs?: Partial<Record<AnalysisStageId, number>>;
  elapsedMs?: number;
}

const STAGES: Array<{ id: AnalysisStageId; label: string; fallbackDetail: string }> = [
  {
    id: 'reading',
    label: 'Reading log entries',
    fallbackDetail: 'Validating file format and redacting sensitive tokens',
  },
  {
    id: 'parsing',
    label: 'Extracting timestamps and severity',
    fallbackDetail: 'Streaming chunks and normalizing log fields',
  },
  {
    id: 'patterns',
    label: 'Detecting recurring patterns',
    fallbackDetail: 'Clustering duplicates and flagging frequency spikes',
  },
  {
    id: 'correlating',
    label: 'Correlating related events',
    fallbackDetail: 'Linking precursor warnings before failures and saving baseline',
  },
  {
    id: 'root-cause',
    label: 'Identifying probable root causes',
    fallbackDetail: 'Synthesizing observations, hypotheses, and evidence',
  },
  {
    id: 'recommendations',
    label: 'Generating recommendations',
    fallbackDetail: 'Preparing debugging steps and historical matches',
  },
];

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDuration(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

interface AnalysisProgressPanelProps {
  progress: PipelineProgressState;
  onCancel?: () => void;
}

export function AnalysisProgressPanel({ progress, onCancel }: AnalysisProgressPanelProps) {
  const [localElapsedSec, setLocalElapsedSec] = useState(0);

  useEffect(() => {
    const start = Date.now();
    const timer = setInterval(() => {
      setLocalElapsedSec(Math.floor((Date.now() - start) / 1000));
    }, 500);
    return () => clearInterval(timer);
  }, [progress.sourceName, progress.jobId]);

  const completedSet = new Set(progress.completedStages);
  const isQueued = progress.status === 'queued' || progress.activeStage === 'queued';
  const elapsedLabel =
    progress.elapsedMs !== undefined
      ? formatDuration(progress.elapsedMs)
      : `${localElapsedSec}s`;

  const byteFraction =
    progress.bytesProcessed !== undefined &&
    progress.totalBytes !== undefined &&
    progress.totalBytes > 0
      ? Math.min(1, progress.bytesProcessed / progress.totalBytes)
      : null;

  const canCancel = Boolean(
    onCancel &&
      progress.jobId &&
      (progress.status === 'queued' || progress.status === 'running' || !progress.status)
  );

  return (
    <div
      role="status"
      aria-live="polite"
      className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-5 space-y-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-600 dark:text-blue-400">
              {isQueued ? (
                <Clock className="h-3.5 w-3.5" />
              ) : (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              )}
              {isQueued
                ? `Queued${progress.queuePosition ? ` (#${progress.queuePosition} in line)` : ''}`
                : `Stage ${Math.max(1, progress.stageIndex)} of ${progress.totalStages}`}
            </span>
          </div>
          <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white truncate">
            Analyzing{' '}
            <span className="font-mono text-neutral-700 dark:text-[#e6eaf2]">
              {progress.sourceName}
            </span>
          </h3>
          <p className="text-xs text-neutral-500 dark:text-[#8693ab]">{progress.detail}</p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <div className="text-right font-mono tabular-nums">
            <p className="text-xs font-semibold text-neutral-900 dark:text-white">
              {completedSet.size}/{progress.totalStages} stages done
            </p>
            <p className="text-[11px] text-neutral-500 dark:text-[#8693ab]">
              {elapsedLabel} elapsed
            </p>
          </div>
          {canCancel && (
            <button
              type="button"
              onClick={onCancel}
              className="inline-flex items-center gap-1 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2.5 py-1.5 text-xs font-medium text-neutral-700 dark:text-[#c7d0e0] transition-colors hover:border-red-500/60 hover:text-red-600 dark:hover:text-red-400"
            >
              <X className="h-3.5 w-3.5" />
              Cancel
            </button>
          )}
        </div>
      </div>

      {/* Real measurable stage segments — each segment lights up only as stages actually run/complete */}
      <div className="grid grid-cols-6 gap-1.5" aria-hidden="true">
        {STAGES.map((stage) => {
          const done = completedSet.has(stage.id);
          const active = !isQueued && progress.activeStage === stage.id && !done;
          return (
            <div
              key={stage.id}
              className="h-1.5 overflow-hidden rounded-full bg-neutral-200 dark:bg-[#1c212c]"
            >
              {done ? (
                <div className="h-full w-full bg-emerald-500 transition-colors" />
              ) : active ? (
                stage.id === 'parsing' && byteFraction !== null && byteFraction > 0 ? (
                  <div
                    className="h-full bg-blue-500 transition-[width] duration-200"
                    style={{ width: `${Math.round(byteFraction * 100)}%` }}
                  />
                ) : (
                  <div className="h-full w-full animate-pulse bg-blue-500/80" />
                )
              ) : null}
            </div>
          );
        })}
      </div>

      {/* Live measurable server counters (only shown when actually reported by backend) */}
      {(progress.linesProcessed !== undefined ||
        progress.entriesParsed !== undefined ||
        progress.totalBytes !== undefined) && (
        <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f5f6f8] dark:bg-[#0a0c10] px-3 py-2 font-mono text-[11px] tabular-nums text-neutral-600 dark:text-[#94a0b8]">
          {progress.totalBytes !== undefined && progress.totalBytes > 0 && (
            <span>
              Stream:{' '}
              <strong className="text-neutral-900 dark:text-[#e6eaf2]">
                {formatBytes(progress.bytesProcessed ?? 0)}
              </strong>{' '}
              / {formatBytes(progress.totalBytes)}
            </span>
          )}
          {progress.linesProcessed !== undefined && (
            <span>
              Lines:{' '}
              <strong className="text-neutral-900 dark:text-[#e6eaf2]">
                {progress.linesProcessed.toLocaleString()}
              </strong>
            </span>
          )}
          {progress.entriesParsed !== undefined && (
            <span>
              Entries:{' '}
              <strong className="text-neutral-900 dark:text-[#e6eaf2]">
                {progress.entriesParsed.toLocaleString()}
              </strong>
            </span>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 xl:grid-cols-3">
        {STAGES.map((stage, index) => {
          const isCompleted = completedSet.has(stage.id);
          const isActive = !isQueued && progress.activeStage === stage.id && !isCompleted;
          const durationMs = progress.stageDurationsMs?.[stage.id];

          return (
            <div
              key={stage.id}
              className={`flex items-start gap-2.5 rounded-md border p-3 transition-colors ${
                isCompleted
                  ? 'border-emerald-500/35 bg-emerald-500/8'
                  : isActive
                    ? 'border-blue-500/45 bg-blue-500/10'
                    : 'border-[#e3e7ed] dark:border-[#1e2430] bg-[#f5f6f8] dark:bg-[#0a0c10] opacity-65'
              }`}
            >
              <div
                className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full font-mono text-[11px] ${
                  isCompleted
                    ? 'bg-emerald-500/20 text-emerald-700 dark:text-emerald-400'
                    : isActive
                      ? 'bg-blue-500/20 text-blue-700 dark:text-blue-400'
                      : 'bg-neutral-200 dark:bg-[#1c212c] text-neutral-500 dark:text-[#8693ab]'
                }`}
              >
                {isCompleted ? (
                  <Check className="h-3 w-3" />
                ) : isActive ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : (
                  index + 1
                )}
              </div>

              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-xs font-medium text-neutral-900 dark:text-[#e6eaf2] truncate">
                    {stage.label}
                  </p>
                  {durationMs !== undefined && (
                    <span className="font-mono text-[10px] tabular-nums text-emerald-700 dark:text-emerald-400 shrink-0">
                      {formatDuration(durationMs)}
                    </span>
                  )}
                </div>
                <p className="mt-0.5 text-[11px] leading-snug text-neutral-600 dark:text-[#94a0b8]">
                  {isActive ? progress.detail : stage.fallbackDetail}
                </p>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
