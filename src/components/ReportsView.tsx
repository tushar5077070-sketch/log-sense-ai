import { Download, FileCode2 } from 'lucide-react';
import type { InvestigationRecord } from '../types/logsense';

interface ReportsViewProps {
  investigation: InvestigationRecord | null;
  onNavigateUpload: () => void;
}

export function ReportsView({ investigation, onNavigateUpload }: ReportsViewProps) {
  if (!investigation) {
    return (
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-10 text-center space-y-3 shadow-xs dark:shadow-none">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">
          No Investigation Selected
        </h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Analyze a log file or reopen a saved investigation to preview and download its PDF report.
        </p>
        <button
          type="button"
          onClick={onNavigateUpload}
          className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500"
        >
          Upload Logs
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
    <div className="space-y-6">
      {/* Export Actions Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-5 shadow-xs dark:shadow-none">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Investigation Report Export
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Download a formatted PDF dossier containing log statistics, detected patterns, causality sequence, root cause evidence, and remediation steps.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={handleDownloadJson}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#151e30] px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-slate-400 dark:hover:border-slate-500 whitespace-nowrap shrink-0"
          >
            <FileCode2 className="h-4 w-4" />
            Export JSON
          </button>

          <a
            href={`/api/investigations/${investigation.id}/report.pdf`}
            download
            className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
          >
            <Download className="h-4 w-4" />
            Download PDF Report
          </a>
        </div>
      </div>

      {/* Document Preview */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b111d] p-8 space-y-6 max-w-4xl shadow-xs dark:shadow-none">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-4 space-y-1">
          <p className="font-mono text-xs text-blue-600 dark:text-blue-400">
            LogSense AI Investigation Dossier
          </p>
          <h3 className="text-xl font-semibold text-slate-900 dark:text-white">
            {investigation.fileName}
          </h3>
          <p className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            ID: {investigation.id} · {summary.totalEntries} entries · {summary.timeRange.durationLabel} ·{' '}
            {rca.mode === 'gemini' ? `Gemini (${rca.modelName})` : 'Local Rule-Based Mode'}
          </p>
        </div>

        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 border-b border-slate-200 dark:border-slate-800 pb-5">
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">Critical / Fatal</p>
            <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-red-600 dark:text-red-400">
              {summary.severityCounts.CRITICAL + summary.severityCounts.FATAL}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">Errors</p>
            <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-orange-600 dark:text-orange-400">
              {summary.severityCounts.ERROR}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">Warnings</p>
            <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-amber-600 dark:text-amber-400">
              {summary.severityCounts.WARNING}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">Confidence</p>
            <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
              {rca.confidence.score}% ({rca.confidence.level})
            </p>
          </div>
        </div>

        <div className="space-y-2">
          <h4 className="text-sm font-semibold text-slate-900 dark:text-white">
            Probable Root Cause
          </h4>
          <p className="text-sm text-slate-800 dark:text-slate-200">{rca.probableRootCause}</p>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            {rca.executiveSummary}
          </p>
        </div>

        {causalityGraph && causalityGraph.nodes.length > 0 && (
          <div className="space-y-2">
            <h4 className="text-sm font-semibold text-slate-900 dark:text-white">
              Incident Causality Sequence ({causalityGraph.nodes.length} stages,{' '}
              {causalityGraph.edges.length} links)
            </h4>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              {causalityGraph.disclaimer}
            </p>
            <ul className="space-y-1 font-mono text-xs text-slate-700 dark:text-slate-300">
              {causalityGraph.nodes.slice(0, 6).map((node) => (
                <li key={node.id}>
                  [{node.level}] {node.service} (L{node.lineNumbers.slice(0, 3).join(', L')}) —{' '}
                  {node.title}
                </li>
              ))}
            </ul>
          </div>
        )}

        <div className="space-y-2">
          <h4 className="text-sm font-semibold text-slate-900 dark:text-white">
            Top Identified Patterns
          </h4>
          <ul className="space-y-1.5 font-mono text-xs text-slate-700 dark:text-slate-300">
            {errorClusters.slice(0, 5).map((c) => (
              <li key={c.id}>
                [{c.level}] ({c.count}x) {c.sampleMessage.slice(0, 140)}
              </li>
            ))}
          </ul>
        </div>

        <div className="space-y-2">
          <h4 className="text-sm font-semibold text-slate-900 dark:text-white">
            Key Recommendations
          </h4>
          <ul className="space-y-2 text-xs text-slate-700 dark:text-slate-300">
            {rca.recommendations.map((rec, i) => (
              <li key={i}>
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  {rec.title}:
                </span>{' '}
                {rec.possibleSolutions[0] ?? rec.explanation}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
