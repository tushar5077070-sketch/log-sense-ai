import { ArrowUpRight, FileText, ShieldCheck, Upload } from 'lucide-react';
import type {
  InvestigationListItem,
  InvestigationRecord,
  SampleLogMeta,
} from '../types/logsense';
import { ErrorTrendChart, SeverityDistributionChart } from './Charts';

interface OverviewViewProps {
  investigation: InvestigationRecord | null;
  history: InvestigationListItem[];
  samples: SampleLogMeta[];
  loading: boolean;
  onNavigate: (tab: string) => void;
  onOpenInvestigation: (id: string) => void;
  onRunSample: (sampleId: string) => void;
}

export function OverviewView({
  investigation,
  history,
  samples,
  loading,
  onNavigate,
  onOpenInvestigation,
  onRunSample,
}: OverviewViewProps) {
  if (!investigation) {
    return (
      <div className="space-y-8">
        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-8">
          <div className="max-w-3xl space-y-4">
            <h2 className="text-2xl font-semibold tracking-tight text-white">
              Diagnose production incidents from raw logs in seconds
            </h2>
            <p className="text-sm leading-relaxed text-slate-300">
              Upload any <span className="font-mono text-slate-100">.log</span>,{' '}
              <span className="font-mono text-slate-100">.txt</span>, or{' '}
              <span className="font-mono text-slate-100">.csv</span> file to extract severity levels,
              cluster recurring errors, correlate pre-failure signals, and generate a structured root
              cause analysis report.
            </p>
            <div className="flex flex-wrap items-center gap-3 pt-2">
              <button
                type="button"
                onClick={() => onNavigate('upload')}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
              >
                <Upload className="h-4 w-4" />
                Upload Log File
              </button>
              <button
                type="button"
                onClick={() => onNavigate('history')}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#151e30] px-4 py-2.5 text-sm font-medium text-slate-200 transition-colors hover:border-slate-600 hover:text-white whitespace-nowrap shrink-0"
              >
                View Saved Investigations ({history.length})
              </button>
            </div>
          </div>
        </div>

        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-base font-semibold text-white">
                Quick-Start Incident Scenarios
              </h3>
              <p className="text-xs text-slate-400">
                Launch a realistic failure dataset through the full parsing, pattern detection, and root cause pipeline.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {samples.map((sample) => (
              <div
                key={sample.id}
                className="flex flex-col justify-between rounded-xl border border-slate-800 bg-[#0f1624] p-5"
              >
                <div className="space-y-2">
                  <div className="flex items-center gap-2 text-xs text-slate-400">
                    <span className="font-medium text-blue-400">{sample.category}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">{sample.lineCount} lines</span>
                  </div>
                  <h4 className="text-sm font-semibold text-white">{sample.title}</h4>
                  <p className="text-xs leading-relaxed text-slate-400">{sample.description}</p>
                </div>
                <div className="mt-4 flex items-center justify-between border-t border-slate-800/80 pt-3">
                  <span className="truncate font-mono text-[11px] text-slate-500 max-w-[160px]">
                    {sample.fileName}
                  </span>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => onRunSample(sample.id)}
                    className="inline-flex items-center gap-1 rounded-md bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 transition-colors hover:bg-blue-600 disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    Analyze
                    <ArrowUpRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    );
  }

  const { summary, timeSeries, anomalies, errorClusters, rootCauseReport, redaction } =
    investigation;
  const criticalTotal = summary.severityCounts.CRITICAL + summary.severityCounts.FATAL;
  const spikeCount = anomalies.filter((a) => a.isAnomaly).length;

  return (
    <div className="space-y-6">
      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-4">
          <p className="text-xs text-slate-400">Total Log Entries</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-white">
            {summary.totalEntries.toLocaleString()}
          </p>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {summary.timeRange.durationLabel} · {summary.services.length} service(s)
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-4">
          <p className="text-xs text-slate-400">Total Errors</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-orange-400">
            {summary.severityCounts.ERROR.toLocaleString()}
          </p>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {summary.errorRatePercent}% failure rate
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-4">
          <p className="text-xs text-slate-400">Total Warnings</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-amber-400">
            {summary.severityCounts.WARNING.toLocaleString()}
          </p>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {errorClusters.length} error/warning clusters
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-4">
          <p className="text-xs text-slate-400">Critical &amp; Fatal</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-red-400">
            {criticalTotal.toLocaleString()}
          </p>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {spikeCount} frequency spike(s) detected
          </p>
        </div>
      </div>

      {/* Probable Root Cause Spotlight */}
      <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1.5 max-w-3xl">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span className="font-medium text-blue-400">
                {rootCauseReport.mode === 'gemini'
                  ? `Gemini Root Cause Assessment (${rootCauseReport.modelName})`
                  : 'Local Rule-Based Assessment'}
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                Confidence: {rootCauseReport.confidence.level} ({rootCauseReport.confidence.score}%)
              </span>
              {redaction.redactionCount > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="inline-flex items-center gap-1 text-emerald-400">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    {redaction.redactionCount} secret(s) scrubbed
                  </span>
                </>
              )}
            </div>
            <h3 className="text-base font-semibold text-white">
              {rootCauseReport.probableRootCause}
            </h3>
            <p className="text-sm text-slate-300">{rootCauseReport.executiveSummary}</p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('root-cause')}
              className="rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
            >
              Inspect Full RCA
            </button>
            <button
              type="button"
              onClick={() => onNavigate('assistant')}
              className="rounded-lg border border-slate-700 bg-[#151e30] px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 whitespace-nowrap shrink-0"
            >
              Ask AI Assistant
            </button>
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="xl:col-span-2 rounded-xl border border-slate-800 bg-[#0f1624] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-white">Error Trends Over Time</h3>
              <p className="text-xs text-slate-400">
                Time-bucketed log volume with Z-score anomaly spikes highlighted
              </p>
            </div>
          </div>
          <ErrorTrendChart timeSeries={timeSeries} anomalies={anomalies} />
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-5 space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-white">Severity Distribution</h3>
            <p className="text-xs text-slate-400">
              Normalized level totals across {summary.totalEntries.toLocaleString()} entries
            </p>
          </div>
          <SeverityDistributionChart
            counts={summary.severityCounts}
            total={summary.totalEntries}
          />
        </div>
      </div>

      {/* Services & Recent Investigations */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Service Impact Breakdown</h3>
            <button
              type="button"
              onClick={() => onNavigate('explorer')}
              className="text-xs font-medium text-blue-400 hover:text-blue-300"
            >
              Open Log Explorer
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 font-medium">Service</th>
                  <th className="py-2 text-right font-medium">Entries</th>
                  <th className="py-2 text-right font-medium">Errors / Crit</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {summary.services.slice(0, 8).map((svc) => (
                  <tr key={svc.name} className="hover:bg-slate-800/30">
                    <td className="py-2.5 font-mono text-slate-200">{svc.name}</td>
                    <td className="py-2.5 text-right font-mono tabular-nums text-slate-300">
                      {svc.count.toLocaleString()}
                    </td>
                    <td
                      className={`py-2.5 text-right font-mono tabular-nums ${
                        svc.errorCount > 0 ? 'text-orange-400 font-medium' : 'text-slate-500'
                      }`}
                    >
                      {svc.errorCount.toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Recent Investigations</h3>
            <button
              type="button"
              onClick={() => onNavigate('history')}
              className="text-xs font-medium text-blue-400 hover:text-blue-300"
            >
              View All ({history.length})
            </button>
          </div>
          {history.length === 0 ? (
            <p className="text-xs text-slate-400">No previous investigations saved yet.</p>
          ) : (
            <div className="divide-y divide-slate-800/70">
              {history.slice(0, 5).map((item) => (
                <div
                  key={item.id}
                  className="flex items-center justify-between gap-3 py-2.5"
                >
                  <div className="min-w-0">
                    <button
                      type="button"
                      onClick={() => onOpenInvestigation(item.id)}
                      className="flex items-center gap-2 text-left text-xs font-medium text-slate-100 hover:text-blue-400 truncate max-w-[260px]"
                    >
                      <FileText className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                      <span className="truncate">{item.fileName}</span>
                    </button>
                    <p className="mt-0.5 text-[11px] text-slate-500 font-mono tabular-nums">
                      {item.totalEntries} entries · {item.errorCount} err · {item.criticalCount} crit
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => onOpenInvestigation(item.id)}
                    className="rounded-md border border-slate-700 px-2.5 py-1 text-[11px] text-slate-300 hover:border-slate-500 hover:text-white whitespace-nowrap shrink-0"
                  >
                    Open
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
