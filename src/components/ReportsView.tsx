import { Download, FileCode2, Info } from 'lucide-react';
import type { InvestigationRecord } from '../types/logsense';
import { formatInvestigationSummary } from '../lib/clipboard';
import { CopyButton } from './ui/CopyButton';
import { EmptyState, SectionCard } from './ui/DesignSystem';

interface ReportsViewProps {
  investigation: InvestigationRecord | null;
  onNavigateUpload: () => void;
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

export function ReportsView({
  investigation,
  onNavigateUpload,
  onNotify,
}: ReportsViewProps) {
  if (!investigation) {
    return (
      <EmptyState
        title="No investigation selected"
        description="Analyze a log file or reopen a saved investigation to preview and export its PDF or JSON report."
        actionLabel="Upload logs"
        onAction={onNavigateUpload}
      />
    );
  }

  const { summary, rootCauseReport: rca, errorClusters, causalityGraph } = investigation;
  const isTruncated = investigation.logEntries.length < summary.totalEntries;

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
    <SectionCard
      title="Active investigation report"
      subtitle="Export a formatted PDF dossier or raw JSON bundle with root cause evidence and remediation steps."
      action={
        <div className="flex flex-wrap items-center gap-2">
          <CopyButton
            text={() => formatInvestigationSummary(investigation)}
            label="Copy summary"
            successMessage="Report summary copied"
            onNotify={onNotify}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
          />
          <button
            type="button"
            onClick={() => {
              handleDownloadJson();
              onNotify?.('success', 'JSON report exported', investigation.fileName);
            }}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
          >
            <FileCode2 className="h-3.5 w-3.5" />
            Export JSON
          </button>

          <a
            href={`/api/investigations/${investigation.id}/report.pdf`}
            download
            onClick={() => onNotify?.('info', 'Downloading PDF report', investigation.fileName)}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
          >
            <Download className="h-3.5 w-3.5" />
            Download PDF
          </a>
        </div>
      }
    >
      <div className="space-y-5">
        {isTruncated && (
          <div className="flex items-start gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 px-3.5 py-2 text-xs text-amber-800 dark:text-amber-200">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
            <span>
              Showing {investigation.logEntries.length.toLocaleString()} stored entries out of{' '}
              {summary.totalEntries.toLocaleString()} parsed lines in the JSON export. Aggregate counts reflect the full file.
            </span>
          </div>
        )}

        <div className="border-b border-[#e3e7ed] dark:border-[#1e2430] pb-4 space-y-1">
          <p className="font-mono text-[11px] text-blue-600 dark:text-blue-400">
            LogSense AI Report Preview
          </p>
          <h3 className="font-display text-base font-semibold text-neutral-900 dark:text-white">
            {investigation.fileName}
          </h3>
          <p className="font-mono text-xs text-neutral-500 dark:text-[#8693ab] tabular-nums">
            ID: {investigation.id} · {summary.totalEntries.toLocaleString()} entries ·{' '}
            {summary.timeRange.durationLabel} ·{' '}
            {rca.mode === 'gemini' ? `Gemini (${rca.modelName})` : 'Local Rule-Based Mode'}
          </p>
        </div>

        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4 border-b border-[#e3e7ed] dark:border-[#1e2430] pb-4">
          <div>
            <p className="text-xs text-neutral-500 dark:text-[#8693ab]">Critical / Fatal</p>
            <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-red-600 dark:text-red-400">
              {summary.severityCounts.CRITICAL + summary.severityCounts.FATAL}
            </p>
          </div>
          <div>
            <p className="text-xs text-neutral-500 dark:text-[#8693ab]">Errors</p>
            <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-orange-600 dark:text-orange-400">
              {summary.severityCounts.ERROR}
            </p>
          </div>
          <div>
            <p className="text-xs text-neutral-500 dark:text-[#8693ab]">Warnings</p>
            <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-amber-600 dark:text-amber-400">
              {summary.severityCounts.WARNING}
            </p>
          </div>
          <div>
            <p className="text-xs text-neutral-500 dark:text-[#8693ab]">Confidence</p>
            <p className="mt-1 font-mono text-lg font-semibold tabular-nums text-neutral-900 dark:text-white">
              {rca.confidence.score}% ({rca.confidence.level})
            </p>
          </div>
        </div>

        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h4 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              Probable root cause
            </h4>
            <span className="font-mono text-[11px] text-neutral-600 dark:text-[#94a0b8]">
              Diagnosis: {(rca.diagnosisStatus ?? 'probable').toUpperCase()}
            </span>
          </div>
          <p className="text-sm text-neutral-800 dark:text-[#e6eaf2]">
            {rca.probableRootCause}
          </p>
          <p className="text-xs leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
            {rca.executiveSummary}
          </p>
          {rca.uncertaintyNote && (
            <p className="text-[11px] text-amber-700 dark:text-amber-300">
              {rca.uncertaintyNote}
            </p>
          )}
        </div>

        {rca.potentialImpact && (
          <div className="space-y-1 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-4">
            <h4 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              Potential impact ({rca.potentialImpact.severity})
            </h4>
            <p className="text-xs text-neutral-700 dark:text-[#c7d0e0]">
              {rca.potentialImpact.summary}
            </p>
            <p className="text-[11px] text-neutral-500 dark:text-[#7a869e]">
              {rca.potentialImpact.observedVsInferred}
            </p>
          </div>
        )}

        {rca.missingInformation && rca.missingInformation.length > 0 && (
          <div className="space-y-1.5 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-4">
            <h4 className="font-display text-sm font-semibold text-amber-700 dark:text-amber-400">
              Missing information required to confirm
            </h4>
            <ul className="space-y-1 text-xs text-neutral-700 dark:text-[#c7d0e0]">
              {rca.missingInformation.slice(0, 5).map((gap, i) => (
                <li key={i}>• {gap}</li>
              ))}
            </ul>
          </div>
        )}

        {causalityGraph && causalityGraph.nodes.length > 0 && (
          <div className="space-y-1.5">
            <h4 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              Incident causality sequence ({causalityGraph.nodes.length} stages)
            </h4>
            <p className="text-[11px] text-neutral-500 dark:text-[#7a869e]">
              {causalityGraph.disclaimer}
            </p>
            <ul className="space-y-1 font-mono text-xs text-neutral-700 dark:text-[#c7d0e0]">
              {causalityGraph.nodes.slice(0, 6).map((node) => (
                <li key={node.id}>
                  [{node.level}] {node.service} (L{node.lineNumbers.slice(0, 3).join(', L')}) —{' '}
                  {node.title}
                </li>
              ))}
            </ul>
          </div>
        )}

        {errorClusters.length > 0 && (
          <div className="space-y-1.5">
            <h4 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              Top recurring patterns
            </h4>
            <ul className="space-y-1 font-mono text-xs text-neutral-700 dark:text-[#c7d0e0]">
              {errorClusters.slice(0, 5).map((c) => (
                <li key={c.id}>
                  [{c.level}] ({c.count}x) {c.sampleMessage.slice(0, 140)}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </SectionCard>
  );
}
