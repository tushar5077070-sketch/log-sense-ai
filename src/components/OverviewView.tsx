import { ArrowUpRight, CheckCircle2, FileText, ShieldAlert, ShieldCheck, Upload } from 'lucide-react';
import type {
  InvestigationListItem,
  InvestigationRecord,
  LogLevel,
  SampleLogMeta,
} from '../types/logsense';
import { ErrorTrendChart, SeverityDistributionChart } from './Charts';
import { DashboardSkeleton } from './Skeletons';

interface OverviewViewProps {
  investigation: InvestigationRecord | null;
  history: InvestigationListItem[];
  samples: SampleLogMeta[];
  loading: boolean;
  bootstrapping: boolean;
  onNavigate: (tab: string) => void;
  onOpenExplorerWithLevel: (level: 'ALL' | LogLevel) => void;
  onOpenInvestigation: (id: string) => void;
  onRunSample: (sampleId: string) => void;
  onInspectLine: (lineNumber: number) => void;
}

export function OverviewView({
  investigation,
  history,
  samples,
  loading,
  bootstrapping,
  onNavigate,
  onOpenExplorerWithLevel,
  onOpenInvestigation,
  onRunSample,
  onInspectLine,
}: OverviewViewProps) {
  if (bootstrapping) {
    return <DashboardSkeleton />;
  }

  const totalInvestigations = history.length;
  const activeIncidents = history.filter((h) => h.status !== 'resolved').length;
  const cumulativeLogsAnalyzed = history.reduce((sum, h) => sum + h.totalEntries, 0);

  if (!investigation) {
    return (
      <div className="space-y-8">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-8 space-y-6 shadow-xs dark:shadow-none">
          <div className="max-w-3xl space-y-3">
            <p className="text-xs font-medium text-blue-600 dark:text-blue-400">
              Observability Onboarding
            </p>
            <h2 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
              Understand why production failures happen, not just when
            </h2>
            <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              Upload any <span className="font-mono text-slate-900 dark:text-slate-100">.log</span>,{' '}
              <span className="font-mono text-slate-900 dark:text-slate-100">.txt</span>, or{' '}
              <span className="font-mono text-slate-900 dark:text-slate-100">.csv</span> file to
              extract severity levels, cluster recurring errors, correlate pre-failure signals,
              and generate an interactive Incident Causality Map.
            </p>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-3 border-t border-slate-200 dark:border-slate-800/80 pt-5">
            <div className="space-y-1">
              <p className="text-xs font-semibold text-slate-900 dark:text-white">
                01. Ingest &amp; Scrub
              </p>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Drop logs or run a realistic sample scenario with automatic credential redaction.
              </p>
            </div>
            <div className="space-y-1">
              <p className="text-xs font-semibold text-slate-900 dark:text-white">
                02. Correlate &amp; Map
              </p>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Inspect TF-IDF error clusters, spike anomalies, causality graphs, and AI root cause analysis.
              </p>
            </div>
            <div className="space-y-1">
              <p className="text-xs font-semibold text-slate-900 dark:text-white">
                03. Interrogate &amp; Export
              </p>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Ask grounded follow-up questions with line citations and download PDF incident reports.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('upload')}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
            >
              <Upload className="h-4 w-4" />
              New Investigation
            </button>
            {history.length > 0 && (
              <button
                type="button"
                onClick={() => onNavigate('history')}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#151e30] px-4 py-2.5 text-sm font-medium text-slate-700 dark:text-slate-200 transition-colors hover:border-slate-400 whitespace-nowrap shrink-0"
              >
                Reopen Saved Investigation ({history.length})
              </button>
            )}
          </div>
        </div>

        <div className="space-y-4">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-white">
              Quick-Start Incident Scenarios
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Launch a realistic failure dataset through the full parsing, pattern detection, and root cause pipeline.
            </p>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
            {samples.map((sample) => (
              <div
                key={sample.id}
                className="flex flex-col justify-between rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-5 transition-colors hover:border-slate-300 dark:hover:border-slate-700 shadow-xs dark:shadow-none"
              >
                <div className="space-y-2">
                  <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-medium text-blue-600 dark:text-blue-400">
                      {sample.category}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">{sample.lineCount} lines</span>
                  </div>
                  <h4 className="text-sm font-semibold text-slate-900 dark:text-white">
                    {sample.title}
                  </h4>
                  <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                    {sample.description}
                  </p>
                </div>
                <div className="mt-4 flex items-center justify-between border-t border-slate-200 dark:border-slate-800/80 pt-3">
                  <span className="truncate font-mono text-[11px] text-slate-500 max-w-[160px]">
                    {sample.fileName}
                  </span>
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => onRunSample(sample.id)}
                    className="inline-flex items-center gap-1 rounded-md bg-slate-900 dark:bg-slate-800 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-blue-600 disabled:opacity-50 whitespace-nowrap shrink-0"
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

  const { summary, timeSeries, anomalies, errorClusters, rootCauseReport, redaction, logEntries } =
    investigation;
  const criticalTotal = summary.severityCounts.CRITICAL + summary.severityCounts.FATAL;
  const spikeCount = anomalies.filter((a) => a.isAnomaly).length;

  const healthState =
    criticalTotal > 0
      ? {
          label: 'Degraded — Critical Failures Detected',
          tone: 'text-red-600 dark:text-red-400',
          icon: ShieldAlert,
        }
      : summary.severityCounts.ERROR > 0
        ? {
            label: 'Warning — Active Application Errors',
            tone: 'text-amber-600 dark:text-amber-400',
            icon: ShieldAlert,
          }
        : {
            label: 'Healthy — No Errors Detected',
            tone: 'text-emerald-600 dark:text-emerald-400',
            icon: CheckCircle2,
          };

  const HealthIcon = healthState.icon;

  const recentDetectedErrors = logEntries
    .filter(
      (e) =>
        e.level === 'FATAL' ||
        e.level === 'CRITICAL' ||
        e.level === 'ERROR' ||
        e.level === 'WARNING'
    )
    .slice(0, 6);

  return (
    <div className="space-y-6">
      {/* Application Health Overview */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-5 shadow-xs dark:shadow-none">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1.5 max-w-3xl">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className={`inline-flex items-center gap-1.5 font-semibold ${healthState.tone}`}>
                <HealthIcon className="h-3.5 w-3.5" />
                {healthState.label}
              </span>
              <span className="text-slate-400 dark:text-slate-600" aria-hidden="true">
                ·
              </span>
              <span className="text-slate-600 dark:text-slate-400">
                Status:{' '}
                <span className="font-medium text-slate-900 dark:text-slate-200 capitalize">
                  {investigation.status}
                </span>
              </span>
              <span className="text-slate-400 dark:text-slate-600" aria-hidden="true">
                ·
              </span>
              <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400">
                Confidence {rootCauseReport.confidence.score}% ({rootCauseReport.confidence.level})
              </span>
              {redaction.redactionCount > 0 && (
                <>
                  <span className="text-slate-400 dark:text-slate-600" aria-hidden="true">
                    ·
                  </span>
                  <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    {redaction.redactionCount} secret(s) redacted
                  </span>
                </>
              )}
            </div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              {rootCauseReport.probableRootCause}
            </h2>
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
              {rootCauseReport.executiveSummary}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('root-cause')}
              className="rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
            >
              Open Investigation Workspace
            </button>
            <button
              type="button"
              onClick={() => onNavigate('upload')}
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#151e30] px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors hover:border-slate-400 whitespace-nowrap shrink-0"
            >
              New Investigation
            </button>
          </div>
        </div>
      </div>

      {/* Clickable KPI Strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <button
          type="button"
          onClick={() => onOpenExplorerWithLevel('ALL')}
          className="text-left rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-4 transition-colors hover:border-blue-500 shadow-xs dark:shadow-none"
        >
          <p className="text-xs text-slate-600 dark:text-slate-400">Total Logs Analyzed</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
            {summary.totalEntries.toLocaleString()}
          </p>
          <p className="mt-1 text-[11px] text-slate-500 font-mono tabular-nums">
            {cumulativeLogsAnalyzed.toLocaleString()} across workspace
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('history')}
          className="text-left rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-4 transition-colors hover:border-blue-500 shadow-xs dark:shadow-none"
        >
          <p className="text-xs text-slate-600 dark:text-slate-400">Investigations</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-blue-600 dark:text-blue-400">
            {totalInvestigations.toLocaleString()}
          </p>
          <p className="mt-1 text-[11px] text-slate-500 font-mono tabular-nums">
            {activeIncidents} active incident(s)
          </p>
        </button>

        <button
          type="button"
          onClick={() => onOpenExplorerWithLevel('ERROR')}
          className="text-left rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-4 transition-colors hover:border-orange-500 shadow-xs dark:shadow-none"
        >
          <p className="text-xs text-slate-600 dark:text-slate-400">Error Count</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-orange-600 dark:text-orange-400">
            {summary.severityCounts.ERROR.toLocaleString()}
          </p>
          <p className="mt-1 text-[11px] text-slate-500 font-mono tabular-nums">
            {summary.errorRatePercent}% failure rate · Filter
          </p>
        </button>

        <button
          type="button"
          onClick={() => onOpenExplorerWithLevel('WARNING')}
          className="text-left rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-4 transition-colors hover:border-amber-500 shadow-xs dark:shadow-none"
        >
          <p className="text-xs text-slate-600 dark:text-slate-400">Warning Count</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-amber-600 dark:text-amber-400">
            {summary.severityCounts.WARNING.toLocaleString()}
          </p>
          <p className="mt-1 text-[11px] text-slate-500 font-mono tabular-nums">
            {errorClusters.length} pattern(s) · Filter
          </p>
        </button>

        <button
          type="button"
          onClick={() => onOpenExplorerWithLevel('CRITICAL')}
          className="col-span-2 lg:col-span-1 text-left rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-4 transition-colors hover:border-red-500 shadow-xs dark:shadow-none"
        >
          <p className="text-xs text-slate-600 dark:text-slate-400">Critical Errors</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-red-600 dark:text-red-400">
            {criticalTotal.toLocaleString()}
          </p>
          <p className="mt-1 text-[11px] text-slate-500 font-mono tabular-nums">
            {spikeCount} spike(s) · Filter
          </p>
        </button>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="xl:col-span-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-5 space-y-4 shadow-xs dark:shadow-none">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Error Frequency Over Time
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Time-bucketed log volume with Z-score anomaly spikes highlighted
            </p>
          </div>
          <ErrorTrendChart timeSeries={timeSeries} anomalies={anomalies} />
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-5 space-y-4 shadow-xs dark:shadow-none">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Severity Distribution
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Normalized level totals across {summary.totalEntries.toLocaleString()} entries
            </p>
          </div>
          <SeverityDistributionChart
            counts={summary.severityCounts}
            total={summary.totalEntries}
          />
        </div>
      </div>

      {/* Recent Detected Errors & Recent Investigations */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-5 space-y-4 shadow-xs dark:shadow-none">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Recently Detected Errors
            </h3>
            <button
              type="button"
              onClick={() => onOpenExplorerWithLevel('ALL')}
              className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
            >
              Open Log Explorer
            </button>
          </div>
          {recentDetectedErrors.length === 0 ? (
            <p className="text-xs text-slate-600 dark:text-slate-400">
              No warnings, errors, or critical events in this log file.
            </p>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800/70">
              {recentDetectedErrors.map((errEntry) => (
                <div
                  key={errEntry.lineNumber}
                  className="flex items-start justify-between gap-3 py-2.5"
                >
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex items-center gap-2 font-mono text-[11px]">
                      <span
                        className={`font-semibold ${
                          errEntry.level === 'CRITICAL' || errEntry.level === 'FATAL'
                            ? 'text-red-600 dark:text-red-400'
                            : errEntry.level === 'ERROR'
                              ? 'text-orange-600 dark:text-orange-400'
                              : 'text-amber-600 dark:text-amber-400'
                        }`}
                      >
                        {errEntry.level}
                      </span>
                      <span className="text-slate-400 dark:text-slate-600">·</span>
                      <span className="text-slate-600 dark:text-slate-400">
                        {errEntry.service}
                      </span>
                      <span className="text-slate-400 dark:text-slate-600">·</span>
                      <span className="text-slate-500 tabular-nums">L{errEntry.lineNumber}</span>
                    </div>
                    <p className="truncate font-mono text-xs text-slate-800 dark:text-slate-200">
                      {errEntry.message}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => onInspectLine(errEntry.lineNumber)}
                    className="rounded-md border border-slate-300 dark:border-slate-700 px-2.5 py-1 font-mono text-[11px] text-slate-700 dark:text-slate-300 hover:border-blue-500 hover:text-blue-600 dark:hover:text-blue-300 whitespace-nowrap shrink-0"
                  >
                    Inspect
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-5 space-y-4 shadow-xs dark:shadow-none">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Recent Investigations
            </h3>
            <button
              type="button"
              onClick={() => onNavigate('history')}
              className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
            >
              View All ({history.length})
            </button>
          </div>
          {history.length === 0 ? (
            <p className="text-xs text-slate-600 dark:text-slate-400">
              No previous investigations saved yet.
            </p>
          ) : (
            <div className="grid grid-cols-1 gap-2.5">
              {history.slice(0, 4).map((item) => (
                <div
                  key={item.id}
                  className="flex items-center justify-between gap-3 rounded-lg border border-slate-200 dark:border-slate-800/90 bg-slate-50 dark:bg-[#0b111d] px-3.5 py-2.5 transition-colors hover:border-slate-300 dark:hover:border-slate-700"
                >
                  <div className="min-w-0">
                    <button
                      type="button"
                      onClick={() => onOpenInvestigation(item.id)}
                      className="flex items-center gap-2 text-left text-xs font-medium text-slate-900 dark:text-slate-100 hover:text-blue-600 dark:hover:text-blue-400 truncate max-w-[280px]"
                    >
                      <FileText className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                      <span className="truncate">{item.fileName}</span>
                    </button>
                    <p className="mt-0.5 text-[11px] text-slate-500 font-mono tabular-nums">
                      {item.totalEntries} entries · {item.errorCount} err · {item.criticalCount}{' '}
                      crit · <span className="capitalize">{item.status}</span>
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => onOpenInvestigation(item.id)}
                    className="rounded-md border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-[11px] text-slate-700 dark:text-slate-300 hover:border-slate-400 whitespace-nowrap shrink-0"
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
