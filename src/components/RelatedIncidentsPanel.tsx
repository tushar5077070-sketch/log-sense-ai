import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  GitCompare,
  History,
  Save,
  ShieldCheck,
} from 'lucide-react';
import type {
  HistoricalIncidentMatch,
  IncidentCategory,
  InvestigationRecord,
  MatchVerdict,
} from '../types/logsense';

const CATEGORIES: IncidentCategory[] = [
  'Database',
  'Memory & Performance',
  'Network & Connectivity',
  'Authentication & Security',
  'Configuration',
  'Dependency / Timeout',
  'Resource Exhaustion',
  'Application Error',
  'Uncategorized',
];

const VERDICT_META: Record<MatchVerdict, { label: string; className: string }> = {
  confirmed: {
    label: 'Confirmed match',
    className: 'text-emerald-600 dark:text-emerald-400',
  },
  related: {
    label: 'Related',
    className: 'text-blue-600 dark:text-blue-400',
  },
  rejected: {
    label: 'Dismissed',
    className: 'text-neutral-500 dark:text-[#6f7b92] line-through',
  },
  unverified: {
    label: 'Unverified',
    className: 'text-amber-600 dark:text-amber-400',
  },
};

interface RelatedIncidentsPanelProps {
  investigation: InvestigationRecord;
  savingKnowledge: boolean;
  onSaveKnowledge: (patch: {
    category: IncidentCategory;
    verifiedRootCause: string | null;
    verifiedBy: string | null;
    approvedResolution: string | null;
    resolutionApprovedBy: string | null;
  }) => void;
  onCompareMatch: (targetId: string) => void;
  onOpenInvestigation: (id: string) => void;
}

export function RelatedIncidentsPanel({
  investigation,
  savingKnowledge,
  onSaveKnowledge,
  onCompareMatch,
  onOpenInvestigation,
}: RelatedIncidentsPanelProps) {
  const knowledge = investigation.knowledge;
  const [editing, setEditing] = useState(false);
  const [category, setCategory] = useState<IncidentCategory>(
    knowledge?.category ?? investigation.category ?? 'Uncategorized'
  );
  const [verifiedRootCause, setVerifiedRootCause] = useState(
    knowledge?.verifiedRootCause ?? ''
  );
  const [approvedResolution, setApprovedResolution] = useState(
    knowledge?.approvedResolution ?? ''
  );
  const [reviewer, setReviewer] = useState(
    knowledge?.verifiedBy ?? knowledge?.resolutionApprovedBy ?? ''
  );

  useEffect(() => {
    setCategory(investigation.knowledge?.category ?? investigation.category ?? 'Uncategorized');
    setVerifiedRootCause(investigation.knowledge?.verifiedRootCause ?? '');
    setApprovedResolution(investigation.knowledge?.approvedResolution ?? '');
    setReviewer(
      investigation.knowledge?.verifiedBy ??
        investigation.knowledge?.resolutionApprovedBy ??
        ''
    );
    setEditing(false);
  }, [investigation.id, investigation.knowledge]);

  const matches: HistoricalIncidentMatch[] = investigation.similarIncidents ?? [];
  const visibleMatches = matches.filter((m) => m.verdict !== 'rejected');
  const regressions =
    investigation.status !== 'resolved'
      ? visibleMatches.filter((m) => m.isRegression)
      : [];

  const handleSave = () => {
    onSaveKnowledge({
      category,
      verifiedRootCause: verifiedRootCause.trim() || null,
      verifiedBy: reviewer.trim() || null,
      approvedResolution: approvedResolution.trim() || null,
      resolutionApprovedBy: reviewer.trim() || null,
    });
    setEditing(false);
  };

  return (
    <div className="space-y-4">
      {/* Regression alert if a previously resolved incident appears to have reappeared */}
      {regressions.length > 0 && (
        <div
          role="alert"
          className="rounded-lg border border-amber-500/45 bg-amber-500/10 p-4 space-y-2"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-amber-800 dark:text-amber-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
              <span>
                Previously resolved incident may have reappeared ({regressions[0].signals.compositeScore}% similarity — please verify)
              </span>
            </div>
            <button
              type="button"
              onClick={() => onCompareMatch(regressions[0].targetId)}
              className="inline-flex items-center gap-1 rounded border border-amber-500/50 bg-white/80 dark:bg-[#10131a] px-2.5 py-1 text-xs font-medium text-amber-900 dark:text-amber-200 hover:border-amber-500"
            >
              <GitCompare className="h-3.5 w-3.5" />
              Compare
            </button>
          </div>
          <p className="text-xs text-amber-900/90 dark:text-amber-100/90">
            Matches resolved incident <span className="font-mono font-medium">{regressions[0].fileName}</span>
            {regressions[0].resolvedAt
              ? ` (resolved ${new Date(regressions[0].resolvedAt).toLocaleDateString()})`
              : ''}
            .
          </p>
          {regressions[0].approvedResolution && (
            <div className="rounded border border-emerald-500/35 bg-white/70 dark:bg-[#0b0e14] p-2.5 text-xs">
              <span className="font-medium text-emerald-700 dark:text-emerald-300">
                Prior approved resolution:{' '}
              </span>
              <span className="text-neutral-800 dark:text-[#d5dce8]">
                {regressions[0].approvedResolution}
              </span>
            </div>
          )}
        </div>
      )}

      {/* Incident Knowledge Record (Verified Root Cause, Approved Resolution, Category) */}
      <section className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
            <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              Verified incident knowledge
            </h3>
            <span className="font-mono text-[11px] text-neutral-500 dark:text-[#8693ab]">
              Category: <span className="font-medium text-neutral-800 dark:text-[#d5dce8]">{category}</span>
            </span>
          </div>
          {!editing && (
            <button
              type="button"
              onClick={() => setEditing(true)}
              className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2.5 py-1 text-xs font-medium text-neutral-800 dark:text-neutral-200 hover:border-blue-500"
            >
              {knowledge?.verifiedRootCause || knowledge?.approvedResolution
                ? 'Edit verified knowledge'
                : 'Record verified cause & fix'}
            </button>
          )}
        </div>

        {!editing ? (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0d1016] p-3 space-y-1">
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-medium text-neutral-600 dark:text-[#94a0b8]">
                  Verified root cause
                </span>
                {knowledge?.verifiedBy && (
                  <span className="font-mono text-[10px] text-neutral-500 dark:text-[#7a869e]">
                    by {knowledge.verifiedBy}
                  </span>
                )}
              </div>
              {knowledge?.verifiedRootCause ? (
                <p className="text-xs leading-relaxed text-neutral-900 dark:text-[#e6eaf2]">
                  {knowledge.verifiedRootCause}
                </p>
              ) : (
                <p className="text-xs text-neutral-500 dark:text-[#7a869e]">
                  Not yet verified by an engineer. AI hypotheses remain clearly separated below.
                </p>
              )}
            </div>

            <div className="rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0d1016] p-3 space-y-1">
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-medium text-neutral-600 dark:text-[#94a0b8]">
                  Approved resolution
                </span>
                {knowledge?.resolutionApprovedBy && (
                  <span className="font-mono text-[10px] text-neutral-500 dark:text-[#7a869e]">
                    by {knowledge.resolutionApprovedBy}
                  </span>
                )}
              </div>
              {knowledge?.approvedResolution ? (
                <p className="text-xs leading-relaxed text-neutral-900 dark:text-[#e6eaf2] whitespace-pre-wrap">
                  {knowledge.approvedResolution}
                </p>
              ) : (
                <p className="text-xs text-neutral-500 dark:text-[#7a869e]">
                  No approved remediation recorded yet. Add one after confirming the fix to help future incidents.
                </p>
              )}
            </div>
          </div>
        ) : (
          <div className="space-y-3 rounded-md border border-[#cfd6e1] dark:border-[#2a3140] bg-[#f9fafb] dark:bg-[#0d1016] p-3.5">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="space-y-1 text-xs">
                <span className="font-medium text-neutral-700 dark:text-[#c7d0e0]">
                  Incident category
                </span>
                <select
                  value={category}
                  onChange={(e) => setCategory(e.target.value as IncidentCategory)}
                  className="w-full rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#080a0f] px-2.5 py-1.5 text-xs text-neutral-900 dark:text-white focus:border-blue-500 focus:outline-none"
                >
                  {CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              </label>

              <label className="space-y-1 text-xs">
                <span className="font-medium text-neutral-700 dark:text-[#c7d0e0]">
                  Verified / approved by
                </span>
                <input
                  type="text"
                  value={reviewer}
                  onChange={(e) => setReviewer(e.target.value)}
                  placeholder="Engineer or team name"
                  className="w-full rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#080a0f] px-2.5 py-1.5 text-xs text-neutral-900 dark:text-white placeholder:text-neutral-400 focus:border-blue-500 focus:outline-none"
                />
              </label>
            </div>

            <label className="block space-y-1 text-xs">
              <span className="font-medium text-neutral-700 dark:text-[#c7d0e0]">
                Verified root cause
              </span>
              <textarea
                rows={2}
                value={verifiedRootCause}
                onChange={(e) => setVerifiedRootCause(e.target.value)}
                placeholder="State the confirmed cause once verified from logs, code, or metrics..."
                className="w-full rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#080a0f] px-2.5 py-1.5 text-xs text-neutral-900 dark:text-white placeholder:text-neutral-400 focus:border-blue-500 focus:outline-none"
              />
            </label>

            <label className="block space-y-1 text-xs">
              <span className="font-medium text-neutral-700 dark:text-[#c7d0e0]">
                Approved resolution / runbook
              </span>
              <textarea
                rows={3}
                value={approvedResolution}
                onChange={(e) => setApprovedResolution(e.target.value)}
                placeholder="Record the verified remediation steps teams should follow if this problem returns..."
                className="w-full rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#080a0f] px-2.5 py-1.5 text-xs text-neutral-900 dark:text-white placeholder:text-neutral-400 focus:border-blue-500 focus:outline-none"
              />
            </label>

            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setEditing(false)}
                className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] px-3 py-1.5 text-xs font-medium text-neutral-700 dark:text-neutral-200 hover:border-neutral-400"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={savingKnowledge}
                onClick={handleSave}
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50"
              >
                <Save className="h-3.5 w-3.5" />
                {savingKnowledge ? 'Saving...' : 'Save knowledge'}
              </button>
            </div>
          </div>
        )}
      </section>

      {/* Related Historical Incidents */}
      {matches.length > 0 && (
        <section className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#e3e7ed] dark:border-[#1e2430] px-4 py-3">
            <div className="flex items-center gap-2">
              <History className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
              <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
                Potentially related historical incidents
              </h3>
              <span className="font-mono text-xs tabular-nums text-neutral-500 dark:text-[#8693ab]">
                {matches.length}
              </span>
            </div>
            <span className="text-[11px] text-neutral-500 dark:text-[#7a869e]">
              Same workspace only · verify before assuming identical cause
            </span>
          </div>

          <div className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
            {matches.slice(0, 5).map((m) => {
              const vMeta = VERDICT_META[m.verdict];
              return (
                <div
                  key={m.targetId}
                  className="flex flex-col gap-2.5 px-4 py-3 sm:flex-row sm:items-start sm:justify-between"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
                      <span className="font-mono font-semibold text-neutral-900 dark:text-white truncate">
                        {m.fileName}
                      </span>
                      <span className="font-mono text-[11px] tabular-nums font-medium text-blue-600 dark:text-blue-400">
                        {m.signals.compositeScore}% match
                      </span>
                      <span className={`font-mono text-[11px] ${vMeta.className}`}>
                        {vMeta.label}
                      </span>
                      {m.isRegression && (
                        <span className="font-mono text-[11px] font-medium text-amber-600 dark:text-amber-400">
                          Previously resolved
                        </span>
                      )}
                    </div>

                    <p className="text-xs text-neutral-600 dark:text-[#94a0b8] line-clamp-2">
                      {m.verifiedRootCause ? (
                        <>
                          <CheckCircle2 className="mr-1 inline h-3 w-3 text-emerald-500" />
                          {m.verifiedRootCause}
                        </>
                      ) : (
                        m.probableRootCause
                      )}
                    </p>

                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-neutral-500 dark:text-[#7a869e] tabular-nums">
                      <span>{m.category}</span>
                      <span>Templates {m.signals.templateScore}%</span>
                      <span>Codes {m.signals.errorCodeScore}%</span>
                      <span>Services {m.signals.serviceScore}%</span>
                      <span>Signature {m.signals.signatureScore}%</span>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => onCompareMatch(m.targetId)}
                      className="inline-flex items-center gap-1 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2.5 py-1 text-xs font-medium text-neutral-800 dark:text-neutral-200 hover:border-blue-500"
                    >
                      <GitCompare className="h-3.5 w-3.5" />
                      Compare
                    </button>
                    <button
                      type="button"
                      onClick={() => onOpenInvestigation(m.targetId)}
                      className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] px-2.5 py-1 text-xs font-medium text-neutral-700 dark:text-[#c7d0e0] hover:border-blue-500"
                    >
                      Open
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
