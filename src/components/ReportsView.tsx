import { Download, FileCode2 } from 'lucide-react';
import type { InvestigationRecord } from '../types/logsense';

interface ReportsViewProps {
  investigation: InvestigationRecord | null;
  onNavigateUpload: () => void;
}

export function ReportsView({ investigation, onNavigateUpload }: ReportsViewProps) {
  if (!investigation) {
    return (
      <div className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-10 text-center space-y-3">
        <h2 className="text-base font-semibold text-neutral-900 dark:text-white">
          No investigation selected
        </h2>
        <p className="text-xs text-neutral-600 dark:text-neutral-400">
          Analyze a log file or reopen a saved investigation to export its PDF or JSON report.
        </p>
        <button
          type="button"
          onClick={onNavigateUpload}
          className="rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500"
        >
          Upload logs
        </button>
      </div>
    );
  }

  const { summary, rootCauseReport: rca, errorClusters, causalityGraph } = investigation;

  const handleDownloadJson = () => {
    const blob = new Blob([JSON.stringify(investigation, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `LogSense_${investigation.fileName.replace(/[^A-Za-z0-9_.-]/g, '_')}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-5">
        <div>
          <h1 className="text-base font-semibold text-neutral-900 dark:text-white">
            Export investigation report
          </h1>
          <p className="text-xs text-neutral-600 dark:text-neutral-400">
            Formatted PDF dossier with summary statistics, causality sequence, evidence, and remediation steps.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={handleDownloadJson}
            className="inline-flex items-center gap-1.5 rounded-md border border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#1b1f27] px-3.5 py-2 text-xs font-medium text-neutral-800 dark:text-neutral-200 hover:border-blue-500 whitespace-nowrap shrink-0"
          >
            <FileCode2 className="h-3.5 w-3.5" />
            Export JSON
          </button>

          <a
            href={`/api/investigations/${investigation.id}/report.pdf`}
            download
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
          >
            <Download className="h-3.5 w-3.5" />
            Download PDF
          </a>
        </div>
      </div>

      <div className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-6 space-y-5 max-w-4xl">
        <div className="border-b border-neutral-200 dark:border-[#222732] pb-4 space-y-1">
          <p className="font-mono text-xs text-blue-600 dark:text-blue-400">
            LogSense AI Report Preview
          </p>
          <h2 className="text-lg font-semibold text-neutral-900 dark:text-white">
            {investigation.fileName}
          </h2>
          <p className="font-mono text-xs text-neutral-500 dark:text-neutral-400 tabular-nums">
            ID: {investigation.id} · {summary.totalEntries} entries · {summary.timeRange.durationLabel} ·{' '}
            {rca.mode === 'gemini' ? `Gemini (${rca.modelName})` : 'Local Rule-Based Mode'}
          </p>
        </div>

        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 border-b border-neutral-200 dark:border-[#222732] pb-4">
          <div>
            <p className="text-xs text-neutral-500 dark:text-neutral-400">Critical / Fatal</p>
            <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-red-600 dark:text-red-400">
              {summary.severityCounts.CRITICAL + summary.severityCounts.FATAL}
            </p>
          </div>
          <div>
            <p className="text-xs text-neutral-500 dark:text-neutral-400">Errors</p>
            <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-orange-600 dark:text-orange-400">
              {summary.severityCounts.ERROR}
            </p>
          </div>
          <div>
            <p className="text-xs text-neutral-500 dark:text-neutral-400">Warnings</p>
            <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-amber-600 dark:text-amber-400">
              {summary.severityCounts.WARNING}
            </p>
          </div>
          <div>
            <p className="text-xs text-neutral-500 dark:text-neutral-400">Confidence</p>
            <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-neutral-900 dark:text-neutral-100">
              {rca.confidence.score}% ({rca.confidence.level})
            </p>
          </div>
        </div>

        <div className="space-y-1.5">
          <h3 className="text-sm font-semibold text-neutral-900 dark:text-white">
            Probable root cause
          </h3>
          <p className="text-sm text-neutral-800 dark:text-neutral-200">{rca.probableRootCause}</p>
          <p className="text-xs leading-relaxed text-neutral-600 dark:text-neutral-400">
            {rca.executiveSummary}
          </p>
        </div>

        {causalityGraph && causalityGraph.nodes.length > 0 && (
          <div className="space-y-1.5">
            <h3 className="text-sm font-semibold text-neutral-900 dark:text-white">
              Incident causality sequence ({causalityGraph.nodes.length} stages)
            </h3>
            <p className="text-[11px] text-neutral-500 dark:text-neutral-400">
              {causalityGraph.disclaimer}
            </p>
            <ul className="space-y-1 font-mono text-xs text-neutral-700 dark:text-neutral-300">
              {causalityGraph.nodes.slice(0, 6).map((node) => (
                <li key={node.id}>
                  [{node.level}] {node.service} (L{node.lineNumbers.slice(0, 3).join(', L')}) —{' '}
                  {node.title}
                </li>
              ))}
            </ul>
          </div>
        )}

        <div className="space-y-1.5">
          <h3 className="text-sm font-semibold text-neutral-900 dark:text-white">
            Top recurring patterns
          </h3>
          <ul className="space-y-1 font-mono text-xs text-neutral-700 dark:text-neutral-300">
            {errorClusters.slice(0, 5).map((c) => (
              <li key={c.id}>
                [{c.level}] ({c.count}x) {c.sampleMessage.slice(0, 140)}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
