import { useState } from 'react';
import { RefreshCw, ShieldAlert } from 'lucide-react';
import type { InvestigationRecord } from '../types/logsense';

interface RootCauseViewProps {
  investigation: InvestigationRecord | null;
  geminiConfigured: boolean;
  reanalyzing: boolean;
  onReanalyze: (mode: 'auto' | 'local') => void;
  onInspectLine: (lineNumber: number) => void;
  onNavigateUpload: () => void;
}

export function RootCauseView({
  investigation,
  geminiConfigured,
  reanalyzing,
  onReanalyze,
  onInspectLine,
  onNavigateUpload,
}: RootCauseViewProps) {
  const [expandedChain, setExpandedChain] = useState<string | null>(null);

  if (!investigation) {
    return (
      <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-10 text-center space-y-3">
        <h2 className="text-base font-semibold text-white">No Root Cause Report Available</h2>
        <p className="text-xs text-slate-400">
          Upload an application log or run a sample scenario to generate structured root cause analysis.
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

  const { rootCauseReport: rca, correlationChains, errorClusters, anomalies } = investigation;
  const anomalyList = anomalies.filter((a) => a.isAnomaly);

  return (
    <div className="space-y-6">
      {/* Mode & Action Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-[#0f1624] p-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span
              className={`font-semibold ${
                rca.mode === 'gemini' ? 'text-blue-400' : 'text-amber-400'
              }`}
            >
              {rca.mode === 'gemini'
                ? `Google Gemini Analysis (${rca.modelName})`
                : 'Local Rule-Based Analysis Mode'}
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-400">
              Generated {new Date(rca.generatedAt).toLocaleString()}
            </span>
          </div>
          {rca.notice && (
            <p className="text-xs text-amber-300/90 flex items-center gap-1.5">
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
              className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-blue-500 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${reanalyzing ? 'animate-spin' : ''}`} />
              {reanalyzing ? 'Analyzing...' : 'Re-run with Gemini'}
            </button>
          )}
          <button
            type="button"
            disabled={reanalyzing}
            onClick={() => onReanalyze('local')}
            className="rounded-lg border border-slate-700 bg-[#151e30] px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-slate-500 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            Run Local Rules
          </button>
        </div>
      </div>

      {/* Primary Diagnosis */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-[#0f1624] p-6 space-y-5">
          <div>
            <p className="text-xs font-medium text-blue-400">Probable Root Cause</p>
            <h2 className="mt-1 text-lg font-semibold text-white">{rca.probableRootCause}</h2>
          </div>

          <div className="space-y-1.5 border-t border-slate-800/80 pt-4">
            <h3 className="text-xs font-semibold text-slate-300">What Happened</h3>
            <p className="text-sm leading-relaxed text-slate-300">{rca.executiveSummary}</p>
          </div>

          <div className="space-y-1.5 border-t border-slate-800/80 pt-4">
            <h3 className="text-xs font-semibold text-slate-300">Trigger Event</h3>
            <p className="font-mono text-xs leading-relaxed text-slate-200 bg-[#0b111d] border border-slate-800 rounded-lg p-3">
              {rca.triggerEvent}
            </p>
          </div>
        </div>

        {/* Confidence & Related Errors */}
        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-6 space-y-5">
          <div>
            <p className="text-xs text-slate-400">Diagnostic Confidence</p>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="font-mono text-3xl font-semibold tabular-nums text-white">
                {rca.confidence.score}%
              </span>
              <span
                className={`text-xs font-semibold ${
                  rca.confidence.level === 'High'
                    ? 'text-emerald-400'
                    : rca.confidence.level === 'Medium'
                      ? 'text-amber-400'
                      : 'text-orange-400'
                }`}
              >
                {rca.confidence.level} Confidence
              </span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">
              {rca.confidence.rationale}
            </p>
          </div>

          <div className="border-t border-slate-800/80 pt-4 space-y-2">
            <h3 className="text-xs font-semibold text-slate-300">Alternative Possible Causes</h3>
            <ul className="space-y-1.5 text-xs text-slate-400">
              {rca.alternativeCauses.map((alt, i) => (
                <li key={i} className="leading-relaxed">
                  • {alt}
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>

      {/* Confirmed Observations vs Hypotheses */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-5 space-y-3">
          <div>
            <h3 className="text-sm font-semibold text-emerald-400">
              Confirmed Observations
            </h3>
            <p className="text-xs text-slate-400">
              Facts directly observed in the uploaded log entries
            </p>
          </div>
          <ul className="space-y-2 text-xs leading-relaxed text-slate-200">
            {rca.confirmedObservations.map((obs, idx) => (
              <li key={idx} className="rounded-lg bg-[#0b111d] border border-slate-800/90 p-3">
                {obs}
              </li>
            ))}
          </ul>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-5 space-y-3">
          <div>
            <h3 className="text-sm font-semibold text-purple-400">
              Reasoned Hypotheses
            </h3>
            <p className="text-xs text-slate-400">
              Inferred causal explanations requiring code or infrastructure verification
            </p>
          </div>
          <ul className="space-y-2 text-xs leading-relaxed text-slate-200">
            {rca.hypotheses.map((hyp, idx) => (
              <li key={idx} className="rounded-lg bg-[#0b111d] border border-slate-800/90 p-3">
                {hyp}
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Supporting Log Evidence */}
      <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-5 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-white">Supporting Log Evidence</h3>
          <p className="text-xs text-slate-400">
            Click any cited line to jump directly to its full context in Log Explorer
          </p>
        </div>

        {rca.supportingEvidence.length === 0 ? (
          <p className="text-xs text-slate-400">No specific log lines cited.</p>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {rca.supportingEvidence.map((ev, idx) => (
              <div
                key={`${ev.lineNumber}-${idx}`}
                className="flex flex-wrap items-start justify-between gap-4 py-3"
              >
                <div className="space-y-1 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                    <span className="font-semibold text-blue-400">Line {ev.lineNumber}</span>
                    <span className="text-slate-600" aria-hidden="true">·</span>
                    <span className="text-orange-400">{ev.level}</span>
                    <span className="text-slate-600" aria-hidden="true">·</span>
                    <span className="text-slate-400 tabular-nums">{ev.timestamp}</span>
                  </div>
                  <p className="font-mono text-xs text-slate-200 break-words">{ev.excerpt}</p>
                  <p className="text-xs text-slate-400">{ev.relevance}</p>
                </div>
                <button
                  type="button"
                  onClick={() => onInspectLine(ev.lineNumber)}
                  className="rounded-md border border-slate-700 px-3 py-1.5 font-mono text-xs text-slate-200 transition-colors hover:border-blue-500 hover:text-blue-300 whitespace-nowrap shrink-0"
                >
                  Inspect L{ev.lineNumber}
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Pre-Failure Correlation Chains & Clusters */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-5 space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-white">Pre-Failure Correlation Chains</h3>
            <p className="text-xs text-slate-400">
              Sequences of precursor warnings and errors preceding critical failures
            </p>
          </div>
          {correlationChains.length === 0 ? (
            <p className="text-xs text-slate-400">No multi-step correlation chains detected.</p>
          ) : (
            <div className="space-y-3">
              {correlationChains.map((ch) => {
                const isOpen = expandedChain === ch.id || correlationChains.length === 1;
                return (
                  <div
                    key={ch.id}
                    className="rounded-lg border border-slate-800 bg-[#0b111d] p-3.5 space-y-2"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-2 font-mono text-xs">
                          <span className="font-semibold text-red-400">
                            {ch.failureLevel} @ L{ch.failureLine}
                          </span>
                          <span className="text-slate-600">·</span>
                          <span className="text-slate-400">{ch.failureService}</span>
                          <span className="text-slate-600">·</span>
                          <span className="tabular-nums text-slate-400">
                            {ch.confidenceScore}% link
                          </span>
                        </div>
                        <p className="mt-1 text-xs text-slate-200">{ch.failureMessage}</p>
                      </div>
                      {correlationChains.length > 1 && (
                        <button
                          type="button"
                          onClick={() => setExpandedChain(isOpen ? null : ch.id)}
                          className="text-xs text-blue-400 hover:text-blue-300 whitespace-nowrap shrink-0"
                        >
                          {isOpen ? 'Hide' : `Trace (${ch.precedingEvents.length})`}
                        </button>
                      )}
                    </div>

                    {isOpen && ch.precedingEvents.length > 0 && (
                      <div className="border-t border-slate-800 pt-2 space-y-1.5">
                        {ch.precedingEvents.map((ev) => (
                          <div
                            key={ev.lineNumber}
                            className="flex items-center justify-between gap-2 font-mono text-[11px] text-slate-400"
                          >
                            <span className="truncate">
                              L{ev.lineNumber} [{ev.level}] {ev.service}: {ev.message}
                            </span>
                            <button
                              type="button"
                              onClick={() => onInspectLine(ev.lineNumber)}
                              className="text-blue-400 hover:underline whitespace-nowrap shrink-0"
                            >
                              {ev.deltaSeconds !== null ? `-${ev.deltaSeconds}s` : 'View'}
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-5 space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Recurring Pattern Clusters &amp; Spikes
            </h3>
            <p className="text-xs text-slate-400">
              TF-IDF similarity grouping and Z-score error surge detection ({anomalyList.length}{' '}
              spike(s))
            </p>
          </div>

          {errorClusters.length === 0 ? (
            <p className="text-xs text-slate-400">No recurring error patterns found.</p>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {errorClusters.slice(0, 6).map((cluster) => (
                <div key={cluster.id} className="py-2.5 space-y-1">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-mono font-semibold text-orange-400">
                      {cluster.level} · {cluster.count}x ({cluster.percentage}%)
                    </span>
                    <span className="text-[11px] text-slate-400">{cluster.similarityGroup}</span>
                  </div>
                  <p className="font-mono text-xs text-slate-200 break-words">
                    {cluster.sampleMessage.slice(0, 180)}
                  </p>
                  <div className="flex items-center justify-between text-[11px] text-slate-500">
                    <span>Services: {cluster.services.join(', ')}</span>
                    {cluster.sampleLines[0] && (
                      <button
                        type="button"
                        onClick={() => onInspectLine(cluster.sampleLines[0])}
                        className="font-mono text-blue-400 hover:underline"
                      >
                        Jump L{cluster.sampleLines[0]}
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Recommendations */}
      <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-6 space-y-5">
        <div>
          <h3 className="text-base font-semibold text-white">
            Debugging Steps, Solutions &amp; Prevention
          </h3>
          <p className="text-xs text-slate-400">
            Actionable remediation guidance. Commands and fixes are advisory only and never executed automatically.
          </p>
        </div>

        <div className="space-y-5">
          {rca.recommendations.map((rec, idx) => (
            <div
              key={idx}
              className="rounded-xl border border-slate-800 bg-[#0b111d] p-5 space-y-4"
            >
              <div>
                <h4 className="text-sm font-semibold text-white">
                  {idx + 1}. {rec.title}
                </h4>
                <p className="mt-1 text-xs leading-relaxed text-slate-300">{rec.explanation}</p>
              </div>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-3 border-t border-slate-800/80 pt-4">
                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-blue-400">Debugging Steps</p>
                  <ul className="space-y-1.5 text-xs text-slate-300">
                    {rec.debuggingSteps.map((step, i) => (
                      <li key={i}>• {step}</li>
                    ))}
                  </ul>
                </div>

                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-emerald-400">Possible Solutions</p>
                  <ul className="space-y-1.5 text-xs text-slate-300">
                    {rec.possibleSolutions.map((sol, i) => (
                      <li key={i}>• {sol}</li>
                    ))}
                  </ul>
                </div>

                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-purple-400">Prevention</p>
                  <ul className="space-y-1.5 text-xs text-slate-300">
                    {rec.preventionSteps.map((prev, i) => (
                      <li key={i}>• {prev}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
