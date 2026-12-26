import { useMemo, useState, type ReactNode } from 'react';
import { ChevronDown, ChevronRight, RefreshCw, ShieldAlert } from 'lucide-react';
import type { InvestigationRecord, InvestigationStatus } from '../types/logsense';
import { CausalityMap } from './CausalityMap';
import { ErrorTrendChart, SeverityDistributionChart } from './Charts';

interface RootCauseViewProps {
  investigation: InvestigationRecord | null;
  geminiConfigured: boolean;
  reanalyzing: boolean;
  onReanalyze: (mode: 'auto' | 'local') => void;
  onUpdateStatus: (status: InvestigationStatus) => void;
  onInspectLine: (lineNumber: number) => void;
  onNavigateUpload: () => void;
}

function CollapsibleSection({
  title,
  subtitle,
  defaultOpen = true,
  headerAction,
  children,
}: {
  title: string;
  subtitle?: string;
  defaultOpen?: boolean;
  headerAction?: ReactNode;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);

  return (
    <section className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-3.5 border-b border-neutral-200 dark:border-[#222732]">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          aria-expanded={open}
          className="flex items-start gap-2.5 text-left flex-1 min-w-[220px]"
        >
          <span className="mt-0.5 text-neutral-400">
            {open ? (
              <ChevronDown className="h-4 w-4" />
            ) : (
              <ChevronRight className="h-4 w-4" />
            )}
          </span>
          <div>
            <h2 className="text-sm font-semibold text-neutral-900 dark:text-white">{title}</h2>
            {subtitle && (
              <p className="mt-0.5 text-xs text-neutral-600 dark:text-neutral-400">{subtitle}</p>
            )}
          </div>
        </button>
        {headerAction && <div className="shrink-0">{headerAction}</div>}
      </div>
      {open && <div className="p-5">{children}</div>}
    </section>
  );
}

export function RootCauseView({
  investigation,
  geminiConfigured,
  reanalyzing,
  onReanalyze,
  onUpdateStatus,
  onInspectLine,
  onNavigateUpload,
}: RootCauseViewProps) {
  const timelineEvents = useMemo(() => {
    if (!investigation) return [];
    const significant = investigation.logEntries.filter(
      (e) =>
        e.level === 'FATAL' ||
        e.level === 'CRITICAL' ||
        e.level === 'ERROR' ||
        e.level === 'WARNING'
    );
    return significant.length > 0 ? significant.slice(0, 30) : investigation.logEntries.slice(0, 20);
  }, [investigation]);

  if (!investigation) {
    return (
      <div className="rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] p-10 text-center space-y-3">
        <h2 className="text-base font-semibold text-neutral-900 dark:text-white">
          No active investigation
        </h2>
        <p className="text-xs text-neutral-600 dark:text-neutral-400">
          Upload an application log or run a sample scenario to view root cause analysis, causality mapping, and trends.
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

  const {
    summary,
    rootCauseReport: rca,
    correlationChains,
    causalityGraph,
    errorClusters,
    anomalies,
    timeSeries,
  } = investigation;

  const criticalCount = summary.severityCounts.FATAL + summary.severityCounts.CRITICAL;
  const anomalyList = anomalies.filter((a) => a.isAnomaly);

  return (
    <div className="space-y-5">
      {/* Engine & Status Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-neutral-200 dark:border-[#262b36] bg-white dark:bg-[#161920] px-5 py-3.5">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-semibold text-neutral-900 dark:text-white">
              {rca.mode === 'gemini'
                ? `Gemini AI analysis (${rca.modelName})`
                : 'Local rule-based analysis'}
            </span>
            <span className="text-neutral-400 dark:text-neutral-600" aria-hidden="true">
              ·
            </span>
            <span className="font-mono tabular-nums text-neutral-500 dark:text-neutral-400">
              {new Date(rca.generatedAt).toLocaleString()}
            </span>
          </div>
          {rca.notice && (
            <p className="text-xs text-amber-700 dark:text-amber-300 flex items-center gap-1.5">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
              <span>{rca.notice}</span>
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            role="group"
            aria-label="Investigation status"
            className="flex items-center gap-0.5 rounded-md border border-neutral-200 dark:border-[#262b36] bg-neutral-100 dark:bg-[#0f1115] p-0.5"
          >
            {(['open', 'investigating', 'resolved'] as InvestigationStatus[]).map((status) => (
              <button
                key={status}
                type="button"
                aria-pressed={investigation.status === status}
                onClick={() => onUpdateStatus(status)}
                className={`rounded px-2.5 py-1 text-xs font-medium capitalize transition-colors ${
                  investigation.status === status
                    ? 'bg-white dark:bg-[#222732] text-neutral-900 dark:text-white shadow-xs'
                    : 'text-neutral-600 dark:text-neutral-400 hover:text-neutral-900 dark:hover:text-neutral-200'
                }`}
              >
                {status}
              </button>
            ))}
          </div>

          {geminiConfigured && (
            <button
              type="button"
              disabled={reanalyzing}
              onClick={() => onReanalyze('auto')}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-blue-500 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${reanalyzing ? 'animate-spin' : ''}`} />
              {reanalyzing ? 'Analyzing...' : 'Re-run with Gemini'}
            </button>
          )}
          <button
            type="button"
            disabled={reanalyzing}
            onClick={() => onReanalyze('local')}
            className="rounded-md border border-neutral-300 dark:border-[#2e3442] bg-neutral-50 dark:bg-[#1b1f27] px-3 py-1.5 text-xs font-medium text-neutral-700 dark:text-neutral-200 transition-colors hover:border-blue-500 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            Run local rules
          </button>
        </div>
      </div>

      {/* Probable Root Cause */}
      <CollapsibleSection
        title={rca.probableRootCause}
        subtitle={`Confidence ${rca.confidence.score}% (${rca.confidence.level}) · ${anomalyList.length} anomaly spike(s) · ${correlationChains.length} correlation chain(s)`}
        defaultOpen
      >
        <div className="space-y-5">
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
            <div className="lg:col-span-2 space-y-3">
              <p className="text-sm leading-relaxed text-neutral-700 dark:text-neutral-300">
                {rca.executiveSummary}
              </p>
              <p className="rounded-md border border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#0f1115] px-3.5 py-2.5 font-mono text-xs text-neutral-800 dark:text-neutral-200">
                Trigger: {rca.triggerEvent}
              </p>
            </div>

            <div className="rounded-md border border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#0f1115] p-4 space-y-3">
              <div>
                <p className="text-xs text-neutral-500 dark:text-neutral-400">Confidence</p>
                <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-neutral-900 dark:text-white">
                  {rca.confidence.score}% · {rca.confidence.level}
                </p>
                <p className="mt-1 text-xs leading-relaxed text-neutral-600 dark:text-neutral-400">
                  {rca.confidence.rationale}
                </p>
              </div>
              {rca.alternativeCauses.length > 0 && (
                <div className="border-t border-neutral-200 dark:border-[#222732] pt-3">
                  <p className="text-xs font-medium text-neutral-800 dark:text-neutral-200">
                    Alternative causes
                  </p>
                  <ul className="mt-1 space-y-1 text-xs text-neutral-600 dark:text-neutral-400">
                    {rca.alternativeCauses.map((alt, i) => (
                      <li key={i}>• {alt}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 border-t border-neutral-200 dark:border-[#222732] pt-5">
            <div className="space-y-2">
              <h3 className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                Confirmed observations
              </h3>
              <ul className="space-y-2 text-xs leading-relaxed text-neutral-700 dark:text-neutral-300">
                {rca.confirmedObservations.map((obs, idx) => (
                  <li
                    key={idx}
                    className="border-b border-neutral-200 dark:border-[#222732] pb-2 last:border-none last:pb-0"
                  >
                    {obs}
                  </li>
                ))}
              </ul>
            </div>

            <div className="space-y-2">
              <h3 className="text-xs font-semibold text-blue-700 dark:text-blue-400">
                Reasoned hypotheses
              </h3>
              <ul className="space-y-2 text-xs leading-relaxed text-neutral-700 dark:text-neutral-300">
                {rca.hypotheses.map((hyp, idx) => (
                  <li
                    key={idx}
                    className="border-b border-neutral-200 dark:border-[#222732] pb-2 last:border-none last:pb-0"
                  >
                    {hyp}
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {/* Supporting Log Evidence */}
          <div className="space-y-2.5 border-t border-neutral-200 dark:border-[#222732] pt-5">
            <h3 className="text-xs font-semibold text-neutral-800 dark:text-neutral-200">
              Supporting log evidence
            </h3>
            <div className="divide-y divide-neutral-200 dark:divide-[#222732] rounded-md border border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#0f1115]">
              {rca.supportingEvidence.length === 0 ? (
                <p className="p-4 text-xs text-neutral-500">No specific log lines cited.</p>
              ) : (
                rca.supportingEvidence.map((ev, idx) => (
                  <div
                    key={`${ev.lineNumber}-${idx}`}
                    className="flex flex-wrap items-start justify-between gap-4 p-3.5"
                  >
                    <div className="space-y-1 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                        <span className="font-semibold text-blue-600 dark:text-blue-400">
                          Line {ev.lineNumber}
                        </span>
                        <span className="text-neutral-400">·</span>
                        <span className="text-orange-600 dark:text-orange-400">{ev.level}</span>
                        <span className="text-neutral-400">·</span>
                        <span className="text-neutral-500 tabular-nums">{ev.timestamp}</span>
                      </div>
                      <p className="font-mono text-xs text-neutral-800 dark:text-neutral-200 break-words">
                        {ev.excerpt}
                      </p>
                      <p className="text-xs text-neutral-600 dark:text-neutral-400">{ev.relevance}</p>
                    </div>
                    <button
                      type="button"
                      onClick={() => onInspectLine(ev.lineNumber)}
                      className="rounded border border-neutral-300 dark:border-[#2e3442] px-2.5 py-1 font-mono text-xs text-neutral-700 dark:text-neutral-200 hover:border-blue-500 hover:text-blue-600 dark:hover:text-blue-400 whitespace-nowrap shrink-0"
                    >
                      Inspect L{ev.lineNumber}
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </CollapsibleSection>

      {/* Causality Map */}
      <CollapsibleSection
        title="Incident causality map"
        subtitle="Distinguishes directly observed trace/service sequences from inferred cross-service propagation."
        defaultOpen
      >
        <CausalityMap graph={causalityGraph} onInspectLine={onInspectLine} />
      </CollapsibleSection>

      {/* Frequency & Severity Charts */}
      <CollapsibleSection
        title="Error trends and severity distribution"
        subtitle={`${summary.totalEntries.toLocaleString()} entries · ${criticalCount} critical/fatal · ${summary.severityCounts.ERROR} error`}
        defaultOpen
      >
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
          <div className="xl:col-span-2">
            <ErrorTrendChart timeSeries={timeSeries} anomalies={anomalies} />
          </div>
          <div>
            <SeverityDistributionChart counts={summary.severityCounts} total={summary.totalEntries} />
          </div>
        </div>
      </CollapsibleSection>

      {/* Recurring Error Clusters */}
      {errorClusters.length > 0 && (
        <CollapsibleSection
          title={`Recurring error clusters (${errorClusters.length})`}
          subtitle="Grouped via TF-IDF template similarity."
          defaultOpen={false}
        >
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {errorClusters.slice(0, 8).map((cluster) => (
              <div
                key={cluster.id}
                className="rounded-md border border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#0f1115] p-3.5 space-y-1.5"
              >
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="font-semibold text-orange-600 dark:text-orange-400">
                    {cluster.level} · {cluster.count}x ({cluster.percentage}%)
                  </span>
                  <span className="text-neutral-500">{cluster.similarityGroup}</span>
                </div>
                <p className="font-mono text-xs text-neutral-800 dark:text-neutral-200 break-words">
                  {cluster.sampleMessage.slice(0, 160)}
                </p>
                {cluster.sampleLines[0] && (
                  <button
                    type="button"
                    onClick={() => onInspectLine(cluster.sampleLines[0])}
                    className="font-mono text-[11px] text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    Inspect Line {cluster.sampleLines[0]} →
                  </button>
                )}
              </div>
            ))}
          </div>
        </CollapsibleSection>
      )}

      {/* Recommendations */}
      <CollapsibleSection
        title="Debugging steps and recommendations"
        subtitle="Advisory engineering actions grounded in the identified failure pattern."
        defaultOpen
      >
        <div className="space-y-4">
          {rca.recommendations.map((rec, idx) => (
            <div
              key={idx}
              className="rounded-md border border-neutral-200 dark:border-[#262b36] bg-neutral-50 dark:bg-[#0f1115] p-4 space-y-3"
            >
              <div>
                <h3 className="text-sm font-semibold text-neutral-900 dark:text-white">
                  {idx + 1}. {rec.title}
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-neutral-600 dark:text-neutral-300">
                  {rec.explanation}
                </p>
              </div>
              <div className="grid grid-cols-1 gap-4 md:grid-cols-3 border-t border-neutral-200 dark:border-[#222732] pt-3">
                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-blue-600 dark:text-blue-400">
                    Debugging steps
                  </p>
                  <ul className="space-y-1 text-xs text-neutral-700 dark:text-neutral-300">
                    {rec.debuggingSteps.map((step, i) => (
                      <li key={i}>• {step}</li>
                    ))}
                  </ul>
                </div>
                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                    Possible solutions
                  </p>
                  <ul className="space-y-1 text-xs text-neutral-700 dark:text-neutral-300">
                    {rec.possibleSolutions.map((sol, i) => (
                      <li key={i}>• {sol}</li>
                    ))}
                  </ul>
                </div>
                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-neutral-800 dark:text-neutral-200">
                    Prevention
                  </p>
                  <ul className="space-y-1 text-xs text-neutral-700 dark:text-neutral-300">
                    {rec.preventionSteps.map((prev, i) => (
                      <li key={i}>• {prev}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          ))}
        </div>
      </CollapsibleSection>

      {/* Quick Timeline Reference */}
      {timelineEvents.length > 0 && (
        <CollapsibleSection
          title="Key events snapshot"
          subtitle="Click any event to open its original log line and surrounding context."
          defaultOpen={false}
        >
          <div className="divide-y divide-neutral-200 dark:divide-[#222732]">
            {timelineEvents.slice(0, 10).map((ev) => (
              <button
                key={ev.lineNumber}
                type="button"
                onClick={() => onInspectLine(ev.lineNumber)}
                className="flex w-full items-center justify-between gap-4 py-2 text-left text-xs font-mono hover:text-blue-500"
              >
                <span className="truncate text-neutral-800 dark:text-neutral-200">
                  <span className="mr-2 text-neutral-500">L{ev.lineNumber}</span>
                  <span className="mr-2 text-orange-600 dark:text-orange-400">{ev.level}</span>
                  {ev.message}
                </span>
                <span className="text-blue-600 dark:text-blue-400 shrink-0">Context →</span>
              </button>
            ))}
          </div>
        </CollapsibleSection>
      )}
    </div>
  );
}
