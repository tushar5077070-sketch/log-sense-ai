import { ArrowRight, ArrowUpRight, CheckCircle2, FileText, ShieldAlert, ShieldCheck, Upload } from 'lucide-react';
import type {
  InvestigationListItem,
  InvestigationRecord,
  InvestigationStatus,
  LogLevel,
  SampleLogMeta,
  TimeSeriesBucket,
} from '../types/logsense';
import { formatInvestigationSummary } from '../lib/clipboard';
import { ErrorTrendChart, SeverityDistributionChart } from './Charts';
import { DashboardSkeleton } from './Skeletons';
import { CopyButton } from './ui/CopyButton';
import { MetricCard, PageHeader, SectionCard, STATUS_META, StatusToggle } from './ui/DesignSystem';

interface OverviewViewProps {
  investigation: InvestigationRecord | null;
  history: InvestigationListItem[];
  samples: SampleLogMeta[];
  loading: boolean;
  bootstrapping: boolean;
  onNavigate: (tab: string) => void;
  onOpenExplorerWithLevel: (
    level: 'ALL' | LogLevel,
    service?: string,
    viewMode?: 'flat' | 'grouped'
  ) => void;
  onOpenActiveIncidents: () => void;
  onInspectBucketInTimeline: (bucket: TimeSeriesBucket) => void;
  onOpenInvestigation: (id: string) => void;
  onUpdateStatus: (status: InvestigationStatus) => void;
  onRunSample: (sampleId: string) => void;
  onInspectLine: (lineNumber: number) => void;
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

export function OverviewView({
  investigation,
  history,
  samples,
  loading,
  bootstrapping,
  onNavigate,
  onOpenExplorerWithLevel,
  onOpenActiveIncidents,
  onInspectBucketInTimeline,
  onOpenInvestigation,
  onUpdateStatus,
  onRunSample,
  onInspectLine,
  onNotify,
}: OverviewViewProps) {
  if (bootstrapping) {
    return <DashboardSkeleton />;
  }

  const totalLogsWorkspace = history.reduce((sum, h) => sum + h.totalEntries, 0);
  const totalCriticalWorkspace = history.reduce((sum, h) => sum + h.criticalCount, 0);
  const activeIncidentsCount = history.filter((h) => h.status !== 'resolved').length;

  if (!investigation) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Overview"
          description="Monitor application logs, surface failure spikes, and investigate root causes across services."
        />

        <section className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-6 sm:p-8 space-y-6">
          <div className="max-w-2xl space-y-2.5">
            <h2 className="font-display text-2xl font-semibold tracking-tight text-neutral-900 dark:text-white">
              Don&apos;t just detect errors. Understand why they happen.
            </h2>
            <p className="text-sm leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
              Upload a <span className="font-mono text-neutral-900 dark:text-white">.log</span>,{' '}
              <span className="font-mono text-neutral-900 dark:text-white">.txt</span>,{' '}
              <span className="font-mono text-neutral-900 dark:text-white">.csv</span>, or{' '}
              <span className="font-mono text-neutral-900 dark:text-white">.json / .jsonl</span> file to
              populate error trends, service health, incident timelines, and AI-assisted root cause analysis.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('upload')}
              className="inline-flex items-center gap-2 rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
            >
              <Upload className="h-4 w-4" />
              Upload log file
            </button>
            {history.length > 0 && (
              <button
                type="button"
                onClick={() => onNavigate('history')}
                className="inline-flex items-center gap-2 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-4 py-2 text-sm font-medium text-neutral-800 dark:text-neutral-200 transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
              >
                Open saved ({history.length})
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 gap-4 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-5 md:grid-cols-3 text-xs">
            <div className="space-y-1">
              <p className="font-semibold text-neutral-900 dark:text-white">
                01. Ingest &amp; scrub
              </p>
              <p className="leading-relaxed text-neutral-600 dark:text-[#8693ab]">
                Automatic validation and credential redaction across JSON-lines, syslog, CSV, and stack traces.
              </p>
            </div>
            <div className="space-y-1">
              <p className="font-semibold text-neutral-900 dark:text-white">
                02. Correlate &amp; rank
              </p>
              <p className="leading-relaxed text-neutral-600 dark:text-[#8693ab]">
                TF-IDF error clustering, Z-score anomaly spikes, service health scoring, and causal sequencing.
              </p>
            </div>
            <div className="space-y-1">
              <p className="font-semibold text-neutral-900 dark:text-white">
                03. Investigate &amp; export
              </p>
              <p className="leading-relaxed text-neutral-600 dark:text-[#8693ab]">
                Interactive timeline with surrounding log context, cited AI Q&amp;A, and downloadable PDF reports.
              </p>
            </div>
          </div>
        </section>

        <section className="space-y-3">
          <div>
            <h2 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              Sample incident datasets
            </h2>
            <p className="mt-0.5 text-xs text-neutral-500 dark:text-[#8693ab]">
              Analyze a realistic production log file immediately to explore every dashboard view.
            </p>
          </div>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {samples.map((sample) => (
              <button
                key={sample.id}
                type="button"
                disabled={loading}
                onClick={() => onRunSample(sample.id)}
                className="group flex flex-col justify-between rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 text-left transition-colors duration-150 hover:border-blue-500 hover:bg-[#fafbfc] dark:hover:bg-[#141821] disabled:opacity-50"
              >
                <div className="space-y-1.5">
                  <div className="flex items-center gap-2 text-xs text-neutral-500 dark:text-[#8693ab]">
                    <span className="font-medium text-blue-600 dark:text-blue-400">
                      {sample.category}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">{sample.lineCount} lines</span>
                  </div>
                  <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
                    {sample.title}
                  </h3>
                  <p className="text-xs leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
                    {sample.description}
                  </p>
                </div>
                <div className="mt-3.5 flex items-center justify-between border-t border-[#e3e7ed] dark:border-[#1e2430] pt-2.5 text-xs">
                  <span className="truncate font-mono text-[11px] text-neutral-500 max-w-[180px]">
                    {sample.fileName}
                  </span>
                  <span className="inline-flex items-center gap-1 font-medium text-blue-600 dark:text-blue-400 transition-transform duration-150 group-hover:translate-x-0.5 whitespace-nowrap shrink-0">
                    Analyze
                    <ArrowUpRight className="h-3.5 w-3.5" />
                  </span>
                </div>
              </button>
            ))}
          </div>
        </section>
      </div>
    );
  }

  const { summary, timeSeries, anomalies, errorClusters, rootCauseReport, redaction } =
    investigation;
  const activeCriticalCount = summary.severityCounts.CRITICAL + summary.severityCounts.FATAL;
  const spikeCount = anomalies.filter((a) => a.isAnomaly).length;

  const healthHeadline =
    activeCriticalCount > 0
      ? { label: 'Critical failures detected', color: 'text-red-600 dark:text-red-400', Icon: ShieldAlert }
      : summary.severityCounts.ERROR > 0
        ? { label: 'Active application errors', color: 'text-orange-600 dark:text-orange-400', Icon: ShieldAlert }
        : { label: 'Systems nominal', color: 'text-emerald-600 dark:text-emerald-400', Icon: CheckCircle2 };
  const HealthIcon = healthHeadline.Icon;

  const topServices = summary.services.slice(0, 6);

  return (
    <div className="space-y-5">
      <PageHeader
        title="Overview"
        description={`Real-time summary of ${investigation.fileName} and ${history.length} saved investigation${history.length === 1 ? '' : 's'}.`}
        actions={
          <StatusToggle value={investigation.status} onChange={onUpdateStatus} />
        }
      />

      {/* Primary KPI Strip */}
      <section aria-label="Key metrics" className="grid grid-cols-2 gap-3 xl:grid-cols-4">
        <MetricCard
          label="Total logs analysed"
          value={totalLogsWorkspace.toLocaleString()}
          meta={`${summary.totalEntries.toLocaleString()} in active file →`}
          onClick={() => onOpenExplorerWithLevel('ALL')}
        />
        <MetricCard
          label="Critical errors"
          value={activeCriticalCount.toLocaleString()}
          meta={`${totalCriticalWorkspace.toLocaleString()} across history →`}
          toneClass={
            activeCriticalCount > 0
              ? 'text-red-600 dark:text-red-400'
              : 'text-neutral-900 dark:text-white'
          }
          hoverBorderClass="hover:border-red-500/70"
          onClick={() => onOpenExplorerWithLevel('CRITICAL')}
        />
        <MetricCard
          label="Active incidents"
          value={activeIncidentsCount.toLocaleString()}
          meta={`${history.length} total saved →`}
          toneClass={
            activeIncidentsCount > 0
              ? 'text-amber-600 dark:text-amber-400'
              : 'text-emerald-600 dark:text-emerald-400'
          }
          hoverBorderClass="hover:border-amber-500/70"
          onClick={onOpenActiveIncidents}
        />
        <MetricCard
          label="Error rate"
          value={`${summary.errorRatePercent}%`}
          meta={`${spikeCount} spike${spikeCount === 1 ? '' : 's'} · ${errorClusters.length} grouped pattern${errorClusters.length === 1 ? '' : 's'} →`}
          toneClass={
            summary.errorRatePercent > 0
              ? 'text-orange-600 dark:text-orange-400'
              : 'text-emerald-600 dark:text-emerald-400'
          }
          hoverBorderClass="hover:border-orange-500/70"
          onClick={() => onOpenExplorerWithLevel('ERROR', 'ALL', 'grouped')}
        />
      </section>

      {/* Active Incident Spotlight */}
      <section className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] px-5 py-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 max-w-3xl space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-xs text-neutral-500 dark:text-[#8693ab]">
              <span className={`inline-flex items-center gap-1.5 font-medium ${healthHeadline.color}`}>
                <HealthIcon className="h-3.5 w-3.5" />
                {healthHeadline.label}
              </span>
              {summary.formatDetection && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono text-neutral-700 dark:text-[#c7d0e0]">
                    {summary.formatDetection.label}
                  </span>
                </>
              )}
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{summary.timeRange.durationLabel}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                Confidence {rootCauseReport.confidence.score}% ({rootCauseReport.confidence.level})
              </span>
              {summary.duplicateSummary && summary.duplicateSummary.exactDuplicateEvents > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums text-amber-700 dark:text-amber-300">
                    {summary.duplicateSummary.exactDuplicateEvents} duplicate{summary.duplicateSummary.exactDuplicateEvents === 1 ? '' : 's'}
                  </span>
                </>
              )}
              {summary.malformedLineCount > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums text-neutral-600 dark:text-[#94a0b8]">
                    {summary.malformedLineCount} parse warning{summary.malformedLineCount === 1 ? '' : 's'}
                  </span>
                </>
              )}
              {redaction.redactionCount > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    {redaction.redactionCount} redacted
                  </span>
                </>
              )}
            </div>
            {(summary.isTruncated || summary.compactedFromCount) && (
              <p className="text-[11px] font-mono text-amber-700 dark:text-amber-300">
                {summary.isTruncated && summary.truncatedLineCount
                  ? `Parsed first ${(summary.totalRawLines - summary.truncatedLineCount).toLocaleString()} lines (${summary.truncatedLineCount.toLocaleString()} beyond cap). `
                  : ''}
                {summary.compactedFromCount && summary.storedEntryCount
                  ? `History retains ${summary.storedEntryCount.toLocaleString()} of ${summary.compactedFromCount.toLocaleString()} entries (all failures prioritized).`
                  : ''}
              </p>
            )}
            <h2 className="font-display text-base font-semibold text-neutral-900 dark:text-white">
              {rootCauseReport.probableRootCause}
            </h2>
            <p className="text-xs leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
              {rootCauseReport.executiveSummary}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <CopyButton
              text={() => formatInvestigationSummary(investigation)}
              label="Copy summary"
              copiedLabel="Copied"
              successMessage="Investigation summary copied"
              onNotify={onNotify}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-neutral-200 transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
            />
            {summary.firstFailure && (
              <button
                type="button"
                onClick={() => onInspectLine(summary.firstFailure!.lineNumber)}
                className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 font-mono text-xs text-neutral-800 dark:text-neutral-200 transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
              >
                First failure L{summary.firstFailure.lineNumber}
              </button>
            )}
            <button
              type="button"
              onClick={() => onNavigate('ai-investigation')}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
            >
              Open AI investigation
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </section>

      {/* Error Trends & Severity Distribution */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3 items-stretch">
        <SectionCard
          title="Error trends"
          subtitle={`Time-bucketed log activity across ${summary.totalEntries.toLocaleString()} entries with anomaly spikes marked (!)`}
          className="xl:col-span-2"
          action={
            <button
              type="button"
              onClick={() => onNavigate('incidents')}
              className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
            >
              Open timeline →
            </button>
          }
        >
          <ErrorTrendChart
            timeSeries={timeSeries}
            anomalies={anomalies}
            onSelectBucket={onInspectBucketInTimeline}
          />
        </SectionCard>

        <SectionCard
          title="Severity distribution"
          subtitle="Click a severity row to filter logs"
        >
          <SeverityDistributionChart
            counts={summary.severityCounts}
            total={summary.totalEntries}
            onSelectLevel={(level) => onOpenExplorerWithLevel(level)}
          />
        </SectionCard>
      </div>

      {/* Service Health Overview & Recent Investigations */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 items-stretch">
        <SectionCard
          title="Service health overview"
          subtitle={`Error ratio across ${summary.services.length} service${summary.services.length === 1 ? '' : 's'} in active log`}
          noPadding
          action={
            <button
              type="button"
              onClick={() => onNavigate('services')}
              className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
            >
              All services →
            </button>
          }
        >
          {topServices.length === 0 ? (
            <p className="p-5 text-xs text-neutral-500 dark:text-[#8693ab]">
              No services identified in this investigation.
            </p>
          ) : (
            <div className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
              {topServices.map((svc) => {
                const errRatio = svc.count > 0 ? (svc.errorCount / svc.count) * 100 : 0;
                const status =
                  errRatio >= 40
                    ? { label: 'Critical', textClass: 'text-red-600 dark:text-red-400', barClass: 'bg-red-500' }
                    : svc.errorCount > 0
                      ? { label: 'Degraded', textClass: 'text-amber-600 dark:text-amber-400', barClass: 'bg-amber-500' }
                      : { label: 'Healthy', textClass: 'text-emerald-600 dark:text-emerald-400', barClass: 'bg-emerald-500' };

                return (
                  <button
                    key={svc.name}
                    type="button"
                    onClick={() => onOpenExplorerWithLevel('ALL', svc.name)}
                    className="flex w-full items-center justify-between gap-4 px-5 py-3 text-left transition-colors hover:bg-[#f9fafb] dark:hover:bg-[#161a23]"
                  >
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="truncate font-mono font-medium text-neutral-900 dark:text-white">
                          {svc.name}
                        </span>
                        <span className={`font-medium shrink-0 ${status.textClass}`}>
                          {status.label}
                        </span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#e3e7ed] dark:bg-[#1c212c]">
                        <div
                          className={`h-full rounded-full ${status.barClass}`}
                          style={{ width: `${svc.errorCount > 0 ? Math.max(4, errRatio) : 100}%`, opacity: svc.errorCount > 0 ? 1 : 0.45 }}
                        />
                      </div>
                    </div>
                    <div className="w-24 text-right font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#8693ab] shrink-0">
                      <div className="text-neutral-800 dark:text-neutral-200">
                        {svc.errorCount} err
                      </div>
                      <div>{svc.count} logs</div>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </SectionCard>

        <SectionCard
          title="Recent investigations"
          subtitle="Latest analyzed files persisted in SQLite"
          noPadding
          action={
            <button
              type="button"
              onClick={() => onNavigate('history')}
              className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
            >
              View history ({history.length}) →
            </button>
          }
        >
          {history.length === 0 ? (
            <p className="p-5 text-xs text-neutral-500 dark:text-[#8693ab]">
              No saved investigations yet.
            </p>
          ) : (
            <div className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
              {history.slice(0, 6).map((item) => {
                const isCurrent = item.id === investigation.id;
                const statusMeta = STATUS_META[item.status] ?? STATUS_META.investigating;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => onOpenInvestigation(item.id)}
                    className={`flex w-full items-center justify-between gap-4 px-5 py-3 text-left transition-colors ${
                      isCurrent
                        ? 'bg-blue-500/8'
                        : 'hover:bg-[#f9fafb] dark:hover:bg-[#161a23]'
                    }`}
                  >
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex items-center gap-2 text-xs">
                        <FileText className="h-3.5 w-3.5 shrink-0 text-neutral-400" />
                        <span className="truncate font-mono font-medium text-neutral-900 dark:text-white">
                          {item.fileName}
                        </span>
                        {isCurrent && (
                          <span className="font-mono text-[10px] text-blue-600 dark:text-blue-400 shrink-0">
                            Active
                          </span>
                        )}
                      </div>
                      <p className="truncate text-[11px] text-neutral-500 dark:text-[#8693ab]">
                        {item.probableRootCause}
                      </p>
                    </div>
                    <div className="text-right font-mono text-[11px] tabular-nums shrink-0 space-y-0.5">
                      <div className={statusMeta.textClass}>{statusMeta.label}</div>
                      <div className="text-neutral-500 dark:text-[#7a869e]">
                        {item.errorCount} err · {item.criticalCount} crit
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </SectionCard>
      </div>
    </div>
  );
}
