import { useEffect, useState } from 'react';
import { Check, Loader2 } from 'lucide-react';
import type { AnalysisStageId } from '../types/logsense';

export interface PipelineProgressState {
  activeStage: AnalysisStageId;
  completedStages: AnalysisStageId[];
  detail: string;
  percent: number;
  sourceName: string;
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
    fallbackDetail: 'Normalizing log lines, services, and stack traces',
  },
  {
    id: 'patterns',
    label: 'Detecting recurring patterns',
    fallbackDetail: 'Running TF-IDF similarity clustering and spike detection',
  },
  {
    id: 'correlating',
    label: 'Correlating related events',
    fallbackDetail: 'Linking precursor warnings before critical failures',
  },
  {
    id: 'root-cause',
    label: 'Identifying probable root causes',
    fallbackDetail: 'Synthesizing observations, hypotheses, and evidence',
  },
  {
    id: 'recommendations',
    label: 'Generating recommendations',
    fallbackDetail: 'Preparing debugging steps and saving investigation',
  },
];

interface AnalysisProgressPanelProps {
  progress: PipelineProgressState;
}

export function AnalysisProgressPanel({ progress }: AnalysisProgressPanelProps) {
  const [elapsedSec, setElapsedSec] = useState(0);

  useEffect(() => {
    const start = Date.now();
    const timer = setInterval(() => {
      setElapsedSec(Math.floor((Date.now() - start) / 1000));
    }, 500);
    return () => clearInterval(timer);
  }, [progress.sourceName]);

  const completedSet = new Set(progress.completedStages);

  return (
    <div
      role="status"
      aria-live="polite"
      className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-5 space-y-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <p className="text-xs font-medium text-blue-600 dark:text-blue-400">
            Analysis pipeline running
          </p>
          <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
            Analyzing{' '}
            <span className="font-mono text-neutral-700 dark:text-[#e6eaf2]">
              {progress.sourceName}
            </span>
          </h3>
          <p className="text-xs text-neutral-500 dark:text-[#8693ab]">{progress.detail}</p>
        </div>

        <div className="text-right font-mono tabular-nums">
          <p className="text-lg font-semibold text-neutral-900 dark:text-white">
            {progress.percent}%
          </p>
          <p className="text-[11px] text-neutral-500 dark:text-[#8693ab]">
            {elapsedSec}s elapsed
          </p>
        </div>
      </div>

      <div className="h-1.5 w-full overflow-hidden rounded-full bg-neutral-200 dark:bg-[#1c212c]">
        <div
          className="h-full rounded-full bg-blue-500 transition-[width] duration-300"
          style={{ width: `${Math.max(6, progress.percent)}%` }}
        />
      </div>

      <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 xl:grid-cols-3">
        {STAGES.map((stage, index) => {
          const isCompleted = completedSet.has(stage.id);
          const isActive = progress.activeStage === stage.id && !isCompleted;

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

              <div className="min-w-0">
                <p className="text-xs font-medium text-neutral-900 dark:text-[#e6eaf2]">
                  {stage.label}
                </p>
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
