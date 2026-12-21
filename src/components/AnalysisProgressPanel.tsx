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
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-6 space-y-6 shadow-xs dark:shadow-none">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <p className="text-xs font-medium text-blue-600 dark:text-blue-400">
            Active Log Investigation Pipeline
          </p>
          <h3 className="text-base font-semibold text-slate-900 dark:text-white">
            Analyzing{' '}
            <span className="font-mono text-slate-700 dark:text-slate-200">
              {progress.sourceName}
            </span>
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">{progress.detail}</p>
        </div>

        <div className="text-right font-mono tabular-nums">
          <p className="text-xl font-semibold text-slate-900 dark:text-white">
            {progress.percent}%
          </p>
          <p className="text-[11px] text-slate-500 dark:text-slate-400">
            {elapsedSec}s elapsed
          </p>
        </div>
      </div>

      {/* Progress Bar */}
      <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800/90">
        <div
          className="h-full rounded-full bg-gradient-to-r from-blue-500 to-purple-500 transition-[width] duration-300"
          style={{ width: `${Math.max(6, progress.percent)}%` }}
        />
      </div>

      {/* 6 Stage Checklist */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
        {STAGES.map((stage, index) => {
          const isCompleted = completedSet.has(stage.id);
          const isActive = progress.activeStage === stage.id && !isCompleted;

          return (
            <div
              key={stage.id}
              className={`flex items-start gap-3 rounded-lg border p-3.5 transition-colors ${
                isCompleted
                  ? 'border-emerald-500/30 bg-emerald-50 dark:bg-emerald-500/5'
                  : isActive
                    ? 'border-blue-500/40 bg-blue-50 dark:bg-blue-500/10'
                    : 'border-slate-200 dark:border-slate-800/80 bg-slate-50 dark:bg-[#0b111d] opacity-65'
              }`}
            >
              <div
                className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full font-mono text-[11px] ${
                  isCompleted
                    ? 'bg-emerald-500/20 text-emerald-700 dark:text-emerald-400'
                    : isActive
                      ? 'bg-blue-500/20 text-blue-700 dark:text-blue-400'
                      : 'bg-slate-200 dark:bg-slate-800 text-slate-500'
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
                <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  {stage.label}
                </p>
                <p className="mt-0.5 text-[11px] leading-snug text-slate-600 dark:text-slate-400">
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
