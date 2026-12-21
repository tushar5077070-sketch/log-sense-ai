import { useMemo, useState, type ReactNode } from 'react';
import { ChevronDown, ChevronRight, RefreshCw, ShieldAlert } from 'lucide-react';
import type { InvestigationRecord, InvestigationStatus } from '../types/logsense';
import { CausalityMap } from './CausalityMap';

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
  kicker,
  title,
  subtitle,
  defaultOpen = true,
  headerAction,
  children,
}: {
  kicker: string;
  title: string;
  subtitle?: string;
  defaultOpen?: boolean;
  headerAction?: ReactNode;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);

  return (
    <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] overflow-hidden shadow-xs dark:shadow-none">
      <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4 border-b border-slate-200 dark:border-slate-800/80">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          className="flex items-start gap-3 text-left flex-1 min-w-[220px]"
        >
          <span className="mt-1 text-slate-400">
            {open ? (
              <ChevronDown className="h-4 w-4" />
            ) : (
              <ChevronRight className="h-4 w-4" />
            )}
          </span>
          <div>
            <p className="text-[11px] font-semibold text-blue-600 dark:text-blue-400">
              {kicker}
            </p>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              {title}
            </h2>
            {subtitle && (
              <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">{subtitle}</p>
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
    if (significant.length > 0) {
      return significant.slice(0, 35);
    }
    return investigation.logEntries.slice(0, 20);
  }, [investigation]);

  if (!investigation) {
    return (
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-10 text-center space-y-3">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">
          No Active Investigation
        </h2>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Upload an application log or run a sample scenario to open the Investigation Workspace.
        </p>
        <button
          type="button"
          onClick={onNavigateUpload}
          className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-medium text-white hover:bg-blue-500"
        >
          New Investigation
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
  } = investigation;

  const criticalCount = summary.severityCounts.FATAL + summary.severityCounts.CRITICAL;
  const affectedCount =
    criticalCount + summary.severityCounts.ERROR + summary.severityCounts.WARNING;
  const severityLabel =
    criticalCount > 0
      ? 'Critical'
      : summary.severityCounts.ERROR > 0
        ? 'High'
        : summary.severityCounts.WARNING > 0
          ? 'Moderate'
          : 'Healthy';

  const severityTone =
    criticalCount > 0
      ? 'text-red-600 dark:text-red-400'
      : summary.severityCounts.ERROR > 0
        ? 'text-orange-600 dark:text-orange-400'
        : summary.severityCounts.WARNING > 0
          ? 'text-amber-600 dark:text-amber-400'
          : 'text-emerald-600 dark:text-emerald-400';

  const detectionTime =
    summary.firstFailure?.timestamp ?? summary.timeRange.start ?? investigation.createdAt;
  const anomalyList = anomalies.filter((a) => a.isAnomaly);

  return (
    <div className="space-y-6">
      {/* Analysis Engine Notice & Actions */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-4 shadow-xs dark:shadow-none">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span
              className={`font-semibold ${
                rca.mode === 'gemini'
                  ? 'text-purple-700 dark:text-purple-300'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
            >
              {rca.mode === 'gemini'
                ? `AI Analysis · Google Gemini (${rca.modelName})`
                : 'Local Rule-Based Analysis Mode'}
            </span>
            <span className="text-slate-400 dark:text-slate-600" aria-hidden="true">
              ·
            </span>
            <span className="font-mono tabular-nums text-slate-600 dark:text-slate-400">
              {new Date(rca.generatedAt).toLocaleString()}
            </span>
          </div>
          {rca.notice && (
            <p className="text-xs text-amber-700 dark:text-amber-300/90 flex items-center gap-1.5">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
              <span>{rca.notice}</span>
            </p>
          )}
        </div>

        <div className="flex items-center gap-2">
          {geminiConfigured && (
            <button
              type="button"
              disabled={reanalyzing}
              onClick={() => onReanalyze('auto')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-blue-600 to-purple-600 px-3 py-1.5 text-xs font-medium text-white transition-opacity hover:opacity-90 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${reanalyzing ? 'animate-spin' : ''}`} />
              {reanalyzing ? 'Analyzing...' : 'Re-run with Gemini'}
            </button>
          )}
          <button
            type="button"
            disabled={reanalyzing}
            onClick={() => onReanalyze('local')}
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#151e30] px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors hover:border-slate-400 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            Run Local Rules
          </button>
        </div>
      </div>

      {/* A. Incident Overview */}
      <CollapsibleSection
        kicker="Section A · Incident Overview"
        title={investigation.fileName}
        subtitle={rca.executiveSummary}
        defaultOpen
        headerAction={
          <div className="flex items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-[#090d16] p-1">
            {(['open', 'investigating', 'resolved'] as InvestigationStatus[]).map((status) => (
              <button
                key={status}
                type="button"
                onClick={() => onUpdateStatus(status)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium capitalize transition-colors ${
                  investigation.status === status
                    ? status === 'resolved'
                      ? 'bg-emerald-500/20 text-emerald-700 dark:text-emerald-300'
                      : status === 'investigating'
                        ? 'bg-blue-500/20 text-blue-700 dark:text-blue-300'
                        : 'bg-amber-500/20 text-amber-700 dark:text-amber-300'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {status}
              </button>
            ))}
          </div>
        }
      >
        <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
          <div className="rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50 dark:bg-[#0b111d] p-3.5">
            <p className="text-[11px] text-slate-600 dark:text-slate-400">Incident Severity</p>
            <p className={`mt-1 text-sm font-semibold ${severityTone}`}>{severityLabel}</p>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50 dark:bg-[#0b111d] p-3.5">
            <p className="text-[11px] text-slate-600 dark:text-slate-400">Detection Time</p>
            <p className="mt-1 font-mono text-xs tabular-nums text-slate-800 dark:text-slate-200 truncate">
              {new Date(detectionTime).toLocaleString()}
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50 dark:bg-[#0b111d] p-3.5">
            <p className="text-[11px] text-slate-600 dark:text-slate-400">
              Affected Log Entries
            </p>
            <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-white">
              {affectedCount.toLocaleString()} / {summary.totalEntries.toLocaleString()}
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50 dark:bg-[#0b111d] p-3.5">
            <p className="text-[11px] text-slate-600 dark:text-slate-400">Current Status</p>
            <p className="mt-1 text-sm font-semibold capitalize text-slate-900 dark:text-slate-100">
              {investigation.status}
            </p>
          </div>
        </div>
      </CollapsibleSection>

      {/* Signature Feature: Incident Causality Map */}
      <CollapsibleSection
        kicker="Incident Causality Map"
        title="Chronological Failure Propagation & Dependencies"
        subtitle="Distinguishes directly observed trace/service sequences from inferred cross-service propagation."
        defaultOpen
      >
        <CausalityMap graph={causalityGraph} onInspectLine={onInspectLine} />
      </CollapsibleSection>

      {/* B. Event Timeline */}
      <CollapsibleSection
        kicker="Section B · Event Timeline"
        title="Chronological Failure & Warning Sequence"
        subtitle={`Showing ${timelineEvents.length} key timeline event(s). Click any event to jump to its raw log entry.`}
        defaultOpen
      >
        <div className="max-h-80 overflow-y-auto pr-1 space-y-2">
          {timelineEvents.map((ev) => {
            const isCrit = ev.level === 'CRITICAL' || ev.level === 'FATAL';
            const isErr = ev.level === 'ERROR';
            const isWarn = ev.level === 'WARNING';

            return (
              <button
                key={ev.lineNumber}
                type="button"
                onClick={() => onInspectLine(ev.lineNumber)}
                className="flex w-full items-start justify-between gap-4 rounded-lg border border-slate-200 dark:border-slate-800/80 bg-slate-50 dark:bg-[#0b111d] px-3.5 py-2.5 text-left transition-colors hover:border-blue-500/50 hover:bg-blue-50/40 dark:hover:bg-slate-800/40"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                    <span
                      className={`font-semibold ${
                        isCrit
                          ? 'text-red-600 dark:text-red-400'
                          : isErr
                            ? 'text-orange-600 dark:text-orange-400'
                            : isWarn
                              ? 'text-amber-600 dark:text-amber-400'
                              : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      {ev.level}
                    </span>
                    <span className="text-slate-400 dark:text-slate-600">·</span>
                    <span className="text-slate-700 dark:text-slate-300">{ev.service}</span>
                    <span className="text-slate-400 dark:text-slate-600">·</span>
                    <span className="tabular-nums text-slate-500 dark:text-slate-400">
                      {ev.timestamp
                        ? ev.timestamp.replace('T', ' ').replace('Z', '')
                        : 'No timestamp'}
                    </span>
                  </div>
                  <p className="font-mono text-xs text-slate-800 dark:text-slate-200 break-words">
                    {ev.message}
                  </p>
                </div>
                <span className="font-mono text-[11px] text-blue-600 dark:text-blue-400 whitespace-nowrap shrink-0">
                  L{ev.lineNumber} →
                </span>
              </button>
            );
          })}
        </div>
      </CollapsibleSection>

      {/* C. Root Cause Analysis */}
      <CollapsibleSection
        kicker="Section C · Root Cause Analysis"
        title={rca.probableRootCause}
        subtitle={`Confidence: ${rca.confidence.level} (${rca.confidence.score}%) · ${anomalyList.length} anomaly spike(s) · ${correlationChains.length} correlation chain(s)`}
        defaultOpen
      >
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
            <div className="lg:col-span-2 space-y-4">
              <div>
                <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Explanation of Reasoning &amp; Trigger
                </h3>
                <p className="mt-1.5 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                  {rca.executiveSummary}
                </p>
                <p className="mt-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] p-3 font-mono text-xs text-slate-800 dark:text-slate-200">
                  Trigger: {rca.triggerEvent}
                </p>
              </div>
            </div>

            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] p-4 space-y-3">
              <div>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  Confidence Assessment
                </p>
                <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-white">
                  {rca.confidence.score}% · {rca.confidence.level}
                </p>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  {rca.confidence.rationale}
                </p>
              </div>
              <div className="border-t border-slate-200 dark:border-slate-800 pt-3">
                <p className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Alternative Explanations
                </p>
                <ul className="mt-1.5 space-y-1 text-xs text-slate-600 dark:text-slate-400">
                  {rca.alternativeCauses.map((alt, i) => (
                    <li key={i}>• {alt}</li>
                  ))}
                </ul>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] p-4 space-y-2.5">
              <h3 className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                Confirmed Observations (Direct Log Evidence)
              </h3>
              <ul className="space-y-2 text-xs leading-relaxed text-slate-800 dark:text-slate-200">
                {rca.confirmedObservations.map((obs, idx) => (
                  <li
                    key={idx}
                    className="border-b border-slate-200 dark:border-slate-800/60 pb-2 last:border-none last:pb-0"
                  >
                    {obs}
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] p-4 space-y-2.5">
              <h3 className="text-xs font-semibold text-purple-700 dark:text-purple-300">
                Reasoned Hypotheses
              </h3>
              <ul className="space-y-2 text-xs leading-relaxed text-slate-800 dark:text-slate-200">
                {rca.hypotheses.map((hyp, idx) => (
                  <li
                    key={idx}
                    className="border-b border-slate-200 dark:border-slate-800/60 pb-2 last:border-none last:pb-0"
                  >
                    {hyp}
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {/* Supporting Log Evidence */}
          <div className="space-y-3">
            <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-300">
              Supporting Log Evidence
            </h3>
            <div className="divide-y divide-slate-200 dark:divide-slate-800/80 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d]">
              {rca.supportingEvidence.length === 0 ? (
                <p className="p-4 text-xs text-slate-600 dark:text-slate-400">
                  No specific log lines cited.
                </p>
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
                        <span className="text-slate-400 dark:text-slate-600">·</span>
                        <span className="text-orange-600 dark:text-orange-400">{ev.level}</span>
                        <span className="text-slate-400 dark:text-slate-600">·</span>
                        <span className="text-slate-500 dark:text-slate-400 tabular-nums">
                          {ev.timestamp}
                        </span>
                      </div>
                      <p className="font-mono text-xs text-slate-800 dark:text-slate-200 break-words">
                        {ev.excerpt}
                      </p>
                      <p className="text-xs text-slate-600 dark:text-slate-400">{ev.relevance}</p>
                    </div>
                    <button
                      type="button"
                      onClick={() => onInspectLine(ev.lineNumber)}
                      className="rounded-md border border-slate-300 dark:border-slate-700 px-3 py-1.5 font-mono text-xs text-slate-700 dark:text-slate-200 transition-colors hover:border-blue-500 hover:text-blue-600 dark:hover:text-blue-300 whitespace-nowrap shrink-0"
                    >
                      Jump to L{ev.lineNumber}
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Pattern Clusters Summary */}
          {errorClusters.length > 0 && (
            <div className="space-y-3">
              <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                Recurring Error Clusters ({errorClusters.length})
              </h3>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                {errorClusters.slice(0, 4).map((cluster) => (
                  <div
                    key={cluster.id}
                    className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] p-3.5 space-y-1.5"
                  >
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="font-semibold text-orange-600 dark:text-orange-400">
                        {cluster.level} · {cluster.count}x ({cluster.percentage}%)
                      </span>
                      <span className="text-slate-500 dark:text-slate-400">
                        {cluster.similarityGroup}
                      </span>
                    </div>
                    <p className="font-mono text-xs text-slate-800 dark:text-slate-200 break-words">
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
            </div>
          )}
        </div>
      </CollapsibleSection>

      {/* D. Recommended Actions */}
      <CollapsibleSection
        kicker="Section D · Recommended Actions"
        title="Debugging Instructions, Solutions & Preventive Measures"
        subtitle="Advisory engineering actions grounded in the identified failure pattern."
        defaultOpen
      >
        <div className="space-y-4">
          {rca.recommendations.map((rec, idx) => (
            <div
              key={idx}
              className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] p-4 space-y-4"
            >
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  {idx + 1}. {rec.title}
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                  {rec.explanation}
                </p>
              </div>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-3 border-t border-slate-200 dark:border-slate-800/80 pt-3">
                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-blue-600 dark:text-blue-400">
                    Debugging Instructions
                  </p>
                  <ul className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300">
                    {rec.debuggingSteps.map((step, i) => (
                      <li key={i}>• {step}</li>
                    ))}
                  </ul>
                </div>

                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                    Possible Solutions
                  </p>
                  <ul className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300">
                    {rec.possibleSolutions.map((sol, i) => (
                      <li key={i}>• {sol}</li>
                    ))}
                  </ul>
                </div>

                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-purple-700 dark:text-purple-300">
                    Preventive Measures
                  </p>
                  <ul className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300">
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
    </div>
  );
}
