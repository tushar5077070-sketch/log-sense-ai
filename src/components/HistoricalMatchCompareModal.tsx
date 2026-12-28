import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  GitCompare,
  Link2,
  X,
  XCircle,
} from 'lucide-react';
import type {
  IncidentComparison,
  MatchVerdict,
} from '../types/logsense';

interface HistoricalMatchCompareModalProps {
  comparison: IncidentComparison | null;
  loading: boolean;
  error: string | null;
  savingVerdict: boolean;
  onClose: () => void;
  onSubmitVerdict: (params: {
    sourceId: string;
    targetId: string;
    verdict: MatchVerdict;
    note: string;
    verifiedBy: string;
  }) => void;
  onOpenInvestigation: (id: string) => void;
}

function SignalBar({ label, score }: { label: string; score: number }) {
  const tone =
    score >= 70
      ? 'bg-emerald-500'
      : score >= 40
        ? 'bg-blue-500'
        : 'bg-neutral-400 dark:bg-[#495367]';
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between text-[11px]">
        <span className="text-neutral-600 dark:text-[#94a0b8]">{label}</span>
        <span className="font-mono tabular-nums font-medium text-neutral-900 dark:text-white">
          {score}%
        </span>
      </div>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-neutral-200 dark:bg-[#1c212c]">
        <div
          className={`h-full rounded-full transition-all duration-300 ${tone}`}
          style={{ width: `${Math.max(2, Math.min(100, score))}%` }}
        />
      </div>
    </div>
  );
}

export function HistoricalMatchCompareModal({
  comparison,
  loading,
  error,
  savingVerdict,
  onClose,
  onSubmitVerdict,
  onOpenInvestigation,
}: HistoricalMatchCompareModalProps) {
  const [note, setNote] = useState('');
  const [verifiedBy, setVerifiedBy] = useState('');

  useEffect(() => {
    setNote(comparison?.match.verificationNote ?? '');
    setVerifiedBy(comparison?.match.verifiedBy ?? '');
  }, [comparison?.match.targetId, comparison?.match.verificationNote, comparison?.match.verifiedBy]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const submit = (verdict: MatchVerdict) => {
    if (!comparison) return;
    onSubmitVerdict({
      sourceId: comparison.source.id,
      targetId: comparison.target.id,
      verdict,
      note,
      verifiedBy,
    });
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Compare current and historical incident"
    >
      <div className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-lg border border-[#cfd6e1] dark:border-[#2a3140] bg-white dark:bg-[#10131a] shadow-2xl">
        {/* Header */}
        <div className="flex items-center justify-between gap-3 border-b border-[#e3e7ed] dark:border-[#1e2430] px-5 py-3.5">
          <div className="flex items-center gap-2 min-w-0">
            <GitCompare className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
            <h2 className="font-display text-sm font-semibold text-neutral-900 dark:text-white truncate">
              Incident comparison &amp; match verification
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close comparison dialog"
            className="rounded-md p-1 text-neutral-500 hover:bg-neutral-100 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="overflow-y-auto p-5 space-y-5">
          {loading && (
            <div className="py-12 text-center text-xs text-neutral-500 dark:text-[#8693ab]">
              Computing multi-signal comparison...
            </div>
          )}

          {error && (
            <div className="rounded-md border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-700 dark:text-red-300">
              {error}
            </div>
          )}

          {!loading && comparison && (
            <>
              {/* Caution Banner */}
              <div className="flex items-start gap-2.5 rounded-md border border-amber-500/35 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-800 dark:text-amber-200">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
                <div className="space-y-1">
                  <p>{comparison.cautionNote}</p>
                  {comparison.match.divergenceNotes.length > 0 && (
                    <ul className="list-disc pl-4 space-y-0.5 text-[11px] opacity-90">
                      {comparison.match.divergenceNotes.map((d, i) => (
                        <li key={i}>{d}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              {/* 4-Signal Breakdown */}
              <section className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-[#f9fafb] dark:bg-[#0d1016] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-display text-xs font-semibold text-neutral-900 dark:text-white">
                    Multi-signal similarity breakdown
                  </h3>
                  <span className="font-mono text-xs font-semibold tabular-nums text-blue-600 dark:text-blue-400">
                    Composite {comparison.match.signals.compositeScore}% · {comparison.match.confidenceLabel}
                  </span>
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <SignalBar label="Error templates" score={comparison.match.signals.templateScore} />
                  <SignalBar label="Error codes" score={comparison.match.signals.errorCodeScore} />
                  <SignalBar label="Affected services" score={comparison.match.signals.serviceScore} />
                  <SignalBar label="Failure signature" score={comparison.match.signals.signatureScore} />
                </div>
              </section>

              {/* Side-by-Side Table */}
              <section className="grid grid-cols-1 gap-4 md:grid-cols-2">
                {[
                  { label: 'Current incident', data: comparison.source, isTarget: false },
                  { label: 'Historical incident', data: comparison.target, isTarget: true },
                ].map(({ label, data, isTarget }) => (
                  <div
                    key={data.id}
                    className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#0b0e14] p-4 space-y-3"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="text-[11px] font-medium text-blue-600 dark:text-blue-400">
                          {label}
                        </p>
                        <p className="font-mono text-xs font-semibold text-neutral-900 dark:text-white truncate">
                          {data.fileName}
                        </p>
                        <p className="font-mono text-[11px] text-neutral-500 dark:text-[#7a869e]">
                          {new Date(data.createdAt).toLocaleString()} · {data.category} · {data.status}
                        </p>
                      </div>
                      {isTarget && (
                        <button
                          type="button"
                          onClick={() => onOpenInvestigation(data.id)}
                          className="shrink-0 rounded border border-[#cfd6e1] dark:border-[#2f3747] px-2 py-1 text-[11px] font-medium text-neutral-700 dark:text-neutral-200 hover:border-blue-500"
                        >
                          Open
                        </button>
                      )}
                    </div>

                    <div className="grid grid-cols-3 gap-2 font-mono text-[11px] tabular-nums">
                      <div className="rounded bg-[#f5f6f8] dark:bg-[#131722] p-2">
                        <div className="text-neutral-500 dark:text-[#7a869e]">Errors</div>
                        <div className="font-semibold text-orange-600 dark:text-orange-400">{data.errorCount}</div>
                      </div>
                      <div className="rounded bg-[#f5f6f8] dark:bg-[#131722] p-2">
                        <div className="text-neutral-500 dark:text-[#7a869e]">Critical</div>
                        <div className="font-semibold text-red-600 dark:text-red-400">{data.criticalCount}</div>
                      </div>
                      <div className="rounded bg-[#f5f6f8] dark:bg-[#131722] p-2">
                        <div className="text-neutral-500 dark:text-[#7a869e]">Warnings</div>
                        <div className="font-semibold text-amber-600 dark:text-amber-400">{data.warningCount}</div>
                      </div>
                    </div>

                    <div className="space-y-1 text-xs">
                      <p className="text-[11px] font-medium text-neutral-500 dark:text-[#7a869e]">
                        Services
                      </p>
                      <p className="font-mono text-[11px] text-neutral-800 dark:text-[#d5dce8]">
                        {data.services.length > 0 ? data.services.join(', ') : 'None extracted'}
                      </p>
                    </div>

                    <div className="space-y-1 text-xs">
                      <p className="text-[11px] font-medium text-neutral-500 dark:text-[#7a869e]">
                        Error codes
                      </p>
                      <p className="font-mono text-[11px] text-neutral-800 dark:text-[#d5dce8]">
                        {data.errorCodes.length > 0 ? data.errorCodes.join(', ') : 'None extracted'}
                      </p>
                    </div>

                    <div className="space-y-1 text-xs">
                      <p className="text-[11px] font-medium text-neutral-500 dark:text-[#7a869e]">
                        {data.verifiedRootCause ? 'Verified root cause' : 'AI probable root cause'}
                      </p>
                      <p className="text-xs leading-relaxed text-neutral-800 dark:text-[#d5dce8]">
                        {data.verifiedRootCause ?? data.probableRootCause}
                      </p>
                    </div>

                    {data.approvedResolution && (
                      <div className="rounded-md border border-emerald-500/35 bg-emerald-500/10 p-2.5 space-y-1">
                        <p className="text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
                          Approved resolution
                        </p>
                        <p className="text-xs leading-relaxed text-emerald-900 dark:text-emerald-100 whitespace-pre-wrap">
                          {data.approvedResolution}
                        </p>
                      </div>
                    )}
                  </div>
                ))}
              </section>

              {/* Shared vs Divergent Templates */}
              <section className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] p-4 space-y-3">
                <h3 className="font-display text-xs font-semibold text-neutral-900 dark:text-white">
                  Error pattern overlap
                </h3>
                <div className="space-y-2 text-xs">
                  <div>
                    <p className="text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                      Shared normalized patterns ({comparison.sharedTemplates.length})
                    </p>
                    {comparison.sharedTemplates.length === 0 ? (
                      <p className="mt-1 text-[11px] text-neutral-500 dark:text-[#7a869e]">
                        No identical normalized templates; similarity came from vocabulary, services, or signature.
                      </p>
                    ) : (
                      <ul className="mt-1 space-y-1 font-mono text-[11px] text-neutral-800 dark:text-[#d5dce8]">
                        {comparison.sharedTemplates.map((tpl, i) => (
                          <li key={i} className="rounded bg-emerald-500/8 px-2 py-1 break-all">
                            {tpl}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  {(comparison.onlyInSourceTemplates.length > 0 || comparison.onlyInTargetTemplates.length > 0) && (
                    <div className="grid grid-cols-1 gap-3 pt-1 md:grid-cols-2">
                      <div>
                        <p className="text-[11px] font-medium text-neutral-500 dark:text-[#7a869e]">
                          Only in current ({comparison.onlyInSourceTemplates.length})
                        </p>
                        <ul className="mt-1 space-y-1 font-mono text-[11px] text-neutral-600 dark:text-[#94a0b8]">
                          {comparison.onlyInSourceTemplates.map((tpl, i) => (
                            <li key={i} className="rounded bg-[#f5f6f8] dark:bg-[#141821] px-2 py-1 break-all">
                              {tpl}
                            </li>
                          ))}
                        </ul>
                      </div>
                      <div>
                        <p className="text-[11px] font-medium text-neutral-500 dark:text-[#7a869e]">
                          Only in historical ({comparison.onlyInTargetTemplates.length})
                        </p>
                        <ul className="mt-1 space-y-1 font-mono text-[11px] text-neutral-600 dark:text-[#94a0b8]">
                          {comparison.onlyInTargetTemplates.map((tpl, i) => (
                            <li key={i} className="rounded bg-[#f5f6f8] dark:bg-[#141821] px-2 py-1 break-all">
                              {tpl}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  )}
                </div>
              </section>

              {/* Engineer Match Verification Form */}
              <section className="rounded-lg border border-[#cfd6e1] dark:border-[#2a3140] bg-[#f9fafb] dark:bg-[#0d1016] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-display text-xs font-semibold text-neutral-900 dark:text-white">
                    Engineer verification
                  </h3>
                  <span className="font-mono text-[11px] capitalize text-neutral-500 dark:text-[#8693ab]">
                    Current verdict: {comparison.match.verdict}
                  </span>
                </div>

                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <input
                    type="text"
                    value={verifiedBy}
                    onChange={(e) => setVerifiedBy(e.target.value)}
                    placeholder="Reviewer name (optional)"
                    aria-label="Reviewer name"
                    className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#080a0f] px-3 py-1.5 text-xs text-neutral-900 dark:text-white placeholder:text-neutral-400 focus:border-blue-500 focus:outline-none"
                  />
                  <input
                    type="text"
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    placeholder="Verification note (e.g. Same pool limit config)"
                    aria-label="Verification note"
                    className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#080a0f] px-3 py-1.5 text-xs text-neutral-900 dark:text-white placeholder:text-neutral-400 focus:border-blue-500 focus:outline-none"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={savingVerdict}
                    onClick={() => submit('confirmed')}
                    className="inline-flex items-center gap-1.5 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Confirm same cause
                  </button>
                  <button
                    type="button"
                    disabled={savingVerdict}
                    onClick={() => submit('related')}
                    className="inline-flex items-center gap-1.5 rounded-md border border-blue-500/50 bg-blue-500/10 px-3 py-1.5 text-xs font-medium text-blue-700 dark:text-blue-300 hover:bg-blue-500/20 disabled:opacity-50"
                  >
                    <Link2 className="h-3.5 w-3.5" />
                    Mark related
                  </button>
                  <button
                    type="button"
                    disabled={savingVerdict}
                    onClick={() => submit('rejected')}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-700 dark:text-neutral-200 hover:border-red-500 hover:text-red-600 dark:hover:text-red-400 disabled:opacity-50"
                  >
                    <XCircle className="h-3.5 w-3.5" />
                    Different issue
                  </button>
                </div>
              </section>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
