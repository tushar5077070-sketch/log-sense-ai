import { useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react';
import {
  AlertCircle,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  GitBranch,
  HelpCircle,
  MessageSquare,
  RefreshCw,
  Send,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import type {
  ChatMessage,
  IncidentCategory,
  InvestigationRecord,
  InvestigationStatus,
  LogLevel,
} from '../types/logsense';
import { formatInvestigationSummary } from '../lib/clipboard';
import { AssistantMessageCard, buildStarterQuestions } from './AssistantMessageCard';
import { CausalityMap } from './CausalityMap';
import { ErrorTrendChart, SeverityDistributionChart } from './Charts';
import { RelatedIncidentsPanel } from './RelatedIncidentsPanel';
import { CopyButton } from './ui/CopyButton';
import {
  EmptyState,
  PageHeader,
  SEVERITY_META,
  StatusToggle,
} from './ui/DesignSystem';

interface RootCauseViewProps {
  investigation: InvestigationRecord | null;
  geminiConfigured: boolean;
  reanalyzing: boolean;
  chatSending: boolean;
  chatError: string | null;
  onReanalyze: (mode: 'auto' | 'local') => void;
  onUpdateStatus: (status: InvestigationStatus) => void;
  onSendQuestion: (question: string) => void;
  onClearChat?: () => void;
  onOpenInvestigation?: (id: string) => void;
  savingKnowledge?: boolean;
  onSaveKnowledge?: (patch: {
    category: IncidentCategory;
    verifiedRootCause: string | null;
    verifiedBy: string | null;
    approvedResolution: string | null;
    resolutionApprovedBy: string | null;
  }) => void;
  onCompareMatch?: (targetId: string) => void;
  onInspectLine: (lineNumber: number) => void;
  onOpenExplorerWithLevel?: (level: 'ALL' | LogLevel) => void;
  onOpenAssistantDrawer: () => void;
  onNavigateUpload: () => void;
  slackReady?: boolean;
  githubIssueReady?: boolean;
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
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
    <section className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-3.5 border-b border-[#e3e7ed] dark:border-[#1e2430]">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          aria-expanded={open}
          className="flex items-start gap-2.5 text-left flex-1 min-w-[220px]"
        >
          <span className="mt-0.5 text-neutral-400 dark:text-[#7a869e]">
            {open ? (
              <ChevronDown className="h-4 w-4" />
            ) : (
              <ChevronRight className="h-4 w-4" />
            )}
          </span>
          <div>
            <h2 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              {title}
            </h2>
            {subtitle && (
              <p className="mt-0.5 text-xs text-neutral-500 dark:text-[#8693ab]">
                {subtitle}
              </p>
            )}
          </div>
        </button>
        {headerAction && <div className="shrink-0">{headerAction}</div>}
      </div>
      {open && <div className="animate-panel-expand p-5">{children}</div>}
    </section>
  );
}

export function RootCauseView({
  investigation,
  geminiConfigured,
  reanalyzing,
  chatSending,
  chatError,
  onReanalyze,
  onUpdateStatus,
  onSendQuestion,
  onClearChat,
  onInspectLine,
  onOpenInvestigation,
  savingKnowledge = false,
  onSaveKnowledge,
  onCompareMatch,
  onOpenExplorerWithLevel,
  onOpenAssistantDrawer,
  onNavigateUpload,
  slackReady = false,
  githubIssueReady = false,
  onNotify,
}: RootCauseViewProps) {
  const [questionInput, setQuestionInput] = useState('');
  const [clusterCategory, setClusterCategory] = useState<'all' | 'critical' | 'error' | 'warning'>('all');
  const [notifyingSlack, setNotifyingSlack] = useState(false);
  const [creatingIssue, setCreatingIssue] = useState(false);
  const [createdIssue, setCreatedIssue] = useState<{
    investigationId: string;
    issueUrl: string;
    issueNumber: number;
  } | null>(null);
  const chatInputRef = useRef<HTMLInputElement | null>(null);

  const starterQuestions = useMemo(
    () => (investigation ? buildStarterQuestions(investigation) : []),
    [investigation]
  );

  const lastAssistantId = useMemo(() => {
    if (!investigation) return null;
    for (let i = investigation.chatMessages.length - 1; i >= 0; i--) {
      if (investigation.chatMessages[i].role === 'assistant') {
        return investigation.chatMessages[i].id;
      }
    }
    return null;
  }, [investigation]);

  const timelineEvents = useMemo(() => {
    if (!investigation) return [];
    const significant = investigation.logEntries.filter(
      (e) =>
        e.level === 'FATAL' ||
        e.level === 'CRITICAL' ||
        e.level === 'ERROR' ||
        e.level === 'WARNING'
    );
    return significant.length > 0
      ? significant.slice(0, 30)
      : investigation.logEntries.slice(0, 20);
  }, [investigation]);

  if (!investigation) {
    return (
      <div className="space-y-5">
        <PageHeader
          title="AI Investigation"
          description="Root cause synthesis, causality mapping, and grounded follow-up Q&A for your active incident."
        />
        <EmptyState
          title="No active investigation"
          description="Upload an application log or run a sample scenario to view root cause analysis, causality mapping, and ask follow-up questions."
          actionLabel="Upload logs"
          onAction={onNavigateUpload}
        />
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

  const handleChatSubmit = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = questionInput.trim();
    if (!trimmed || chatSending) return;
    onSendQuestion(trimmed);
    setQuestionInput('');
  };

  const handleNotifySlack = async () => {
    if (notifyingSlack) return;
    setNotifyingSlack(true);
    try {
      const res = await fetch(`/api/integrations/slack/notify/${investigation.id}`, {
        method: 'POST',
      });
      const data = (await res.json()) as { ok?: boolean; message?: string; error?: string };
      if (!res.ok || !data.ok) {
        throw new Error(data.message ?? data.error ?? 'Failed to notify Slack.');
      }
      onNotify?.('success', 'Slack alert sent', data.message);
    } catch (err) {
      onNotify?.('error', 'Slack notification failed', err instanceof Error ? err.message : undefined);
    } finally {
      setNotifyingSlack(false);
    }
  };

  const handleCreateGithubIssue = async () => {
    if (creatingIssue) return;
    setCreatingIssue(true);
    try {
      const res = await fetch(`/api/integrations/github/issues/${investigation.id}`, {
        method: 'POST',
      });
      const data = (await res.json()) as {
        ok?: boolean;
        issueUrl?: string;
        issueNumber?: number;
        error?: string;
      };
      if (!res.ok || !data.ok || !data.issueUrl) {
        throw new Error(data.error ?? 'Failed to create GitHub issue.');
      }
      setCreatedIssue({
        investigationId: investigation.id,
        issueUrl: data.issueUrl,
        issueNumber: data.issueNumber ?? 0,
      });
      onNotify?.(
        'success',
        'GitHub issue created',
        data.issueNumber ? `Issue #${data.issueNumber} opened with redacted evidence.` : undefined
      );
    } catch (err) {
      onNotify?.('error', 'GitHub issue failed', err instanceof Error ? err.message : undefined);
    } finally {
      setCreatingIssue(false);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="AI Investigation"
        description={`${
          rca.mode === 'gemini'
            ? `Gemini AI analysis (${rca.modelName})`
            : 'Local rule-based analysis'
        } · Generated ${new Date(rca.generatedAt).toLocaleString()} · ${investigation.fileName}`}
        actions={
          <>
            <StatusToggle value={investigation.status} onChange={onUpdateStatus} />
            <CopyButton
              text={() => formatInvestigationSummary(investigation)}
              label="Copy report"
              copiedLabel="Copied"
              successMessage="Investigation report copied"
              onNotify={onNotify}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
            />
            {slackReady && (
              <button
                type="button"
                disabled={notifyingSlack}
                onClick={() => void handleNotifySlack()}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Send className="h-3.5 w-3.5" />
                {notifyingSlack ? 'Sending...' : 'Notify Slack'}
              </button>
            )}
            {githubIssueReady && (
              <button
                type="button"
                disabled={creatingIssue}
                onClick={() => void handleCreateGithubIssue()}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <GitBranch className="h-3.5 w-3.5" />
                {creatingIssue ? 'Creating...' : 'Create GitHub Issue'}
              </button>
            )}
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
              className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              Run local rules
            </button>
          </>
        }
      />

      {createdIssue && createdIssue.investigationId === investigation.id && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-800 dark:text-emerald-200"
        >
          <span>
            Created GitHub issue{createdIssue.issueNumber ? ` #${createdIssue.issueNumber}` : ''} with redacted incident evidence.
          </span>
          <a
            href={createdIssue.issueUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 font-medium underline underline-offset-2"
          >
            View on GitHub
            <ExternalLink className="h-3 w-3" />
          </a>
        </div>
      )}

      {rca.notice && (
        <div
          role="status"
          className="flex items-start gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-800 dark:text-amber-200"
        >
          <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
          <span>{rca.notice}</span>
        </div>
      )}

      {/* Historical Incident Intelligence: Regression alerts, Verified Knowledge & Related Matches */}
      {onSaveKnowledge && onCompareMatch && onOpenInvestigation && (
        <RelatedIncidentsPanel
          investigation={investigation}
          savingKnowledge={savingKnowledge}
          onSaveKnowledge={onSaveKnowledge}
          onCompareMatch={onCompareMatch}
          onOpenInvestigation={onOpenInvestigation}
        />
      )}

      {/* Probable Root Cause */}
      <CollapsibleSection
        title={rca.probableRootCause}
        subtitle={`Diagnosis: ${(rca.diagnosisStatus ?? 'probable').toUpperCase()} · Confidence ${rca.confidence.score}% (${rca.confidence.level}) · ${anomalyList.length} anomaly spike(s) · ${correlationChains.length} correlation chain(s)`}
        defaultOpen
        headerAction={
          <span
            className={`font-mono text-[11px] font-medium px-2 py-0.5 rounded border ${
              rca.diagnosisStatus === 'confirmed'
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                : rca.diagnosisStatus === 'inconclusive'
                  ? 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                  : 'border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300'
            }`}
          >
            {rca.diagnosisStatus === 'confirmed'
              ? 'Confirmed'
              : rca.diagnosisStatus === 'inconclusive'
                ? 'Inconclusive'
                : 'Probable hypothesis'}
          </span>
        }
      >
        <div className="space-y-5">
          {rca.uncertaintyNote && (
            <div className="flex items-start gap-2 rounded-md border border-[#e3e7ed] dark:border-[#2a3345] bg-[#f5f6f8] dark:bg-[#0d1118] px-3.5 py-2.5 text-xs text-neutral-700 dark:text-[#c7d0e0]">
              <HelpCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
              <span>
                <strong className="font-medium text-neutral-900 dark:text-white mr-1">
                  Uncertainty note:
                </strong>
                {rca.uncertaintyNote}
              </span>
            </div>
          )}

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
            <div className="lg:col-span-2 space-y-3">
              <p className="text-sm leading-relaxed text-neutral-700 dark:text-[#c7d0e0]">
                {rca.executiveSummary}
              </p>
              <div className="flex items-start justify-between gap-3 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] px-3.5 py-2.5 font-mono text-xs text-neutral-800 dark:text-[#e6eaf2]">
                <div className="min-w-0 break-words">
                  <span className="text-neutral-500 dark:text-[#7a869e] mr-2">Trigger:</span>
                  {rca.triggerEvent}
                </div>
                <CopyButton
                  text={rca.triggerEvent}
                  iconOnly
                  title="Copy trigger event"
                  ariaLabel="Copy trigger event"
                  successMessage="Trigger event copied"
                  onNotify={onNotify}
                />
              </div>

              {rca.potentialImpact && (
                <div className="rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] p-3.5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold text-neutral-900 dark:text-[#e6eaf2]">
                      Potential application impact
                    </h3>
                    <span className="font-mono text-[11px] text-neutral-600 dark:text-[#94a0b8]">
                      Severity:{' '}
                      <strong
                        className={
                          rca.potentialImpact.severity === 'Critical'
                            ? 'text-red-600 dark:text-red-400'
                            : rca.potentialImpact.severity === 'High'
                              ? 'text-orange-600 dark:text-orange-400'
                              : rca.potentialImpact.severity === 'Medium'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-neutral-700 dark:text-[#c7d0e0]'
                        }
                      >
                        {rca.potentialImpact.severity}
                      </strong>
                    </span>
                  </div>
                  <p className="text-xs text-neutral-700 dark:text-[#c7d0e0]">
                    {rca.potentialImpact.summary}
                  </p>
                  {rca.potentialImpact.userFacingEffects.length > 0 && (
                    <ul className="space-y-1 text-xs text-neutral-600 dark:text-[#94a0b8]">
                      {rca.potentialImpact.userFacingEffects.map((effect, i) => (
                        <li key={i}>• {effect}</li>
                      ))}
                    </ul>
                  )}
                  <p className="text-[11px] text-neutral-500 dark:text-[#7a869e] border-t border-[#e3e7ed] dark:border-[#1e2430] pt-2">
                    {rca.potentialImpact.observedVsInferred}
                  </p>
                </div>
              )}
            </div>

            <div className="rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] p-4 space-y-3">
              <div>
                <p className="text-xs text-neutral-500 dark:text-[#8693ab]">Confidence</p>
                <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-neutral-900 dark:text-white">
                  {rca.confidence.score}% · {rca.confidence.level}
                </p>
                <p className="mt-1 text-xs leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
                  {rca.confidence.rationale}
                </p>
              </div>
              {rca.alternativeCauses.length > 0 && (
                <div className="border-t border-[#e3e7ed] dark:border-[#1e2430] pt-3">
                  <p className="text-xs font-medium text-neutral-900 dark:text-[#e6eaf2]">
                    Alternative possible causes
                  </p>
                  <ul className="mt-1 space-y-1 text-xs text-neutral-600 dark:text-[#94a0b8]">
                    {rca.alternativeCauses.map((alt, i) => (
                      <li key={i}>• {alt}</li>
                    ))}
                  </ul>
                </div>
              )}
              {rca.relatedErrors.length > 0 && (
                <div className="border-t border-[#e3e7ed] dark:border-[#1e2430] pt-3">
                  <p className="text-xs font-medium text-neutral-900 dark:text-[#e6eaf2]">
                    Related error patterns
                  </p>
                  <ul className="mt-1 space-y-1 font-mono text-[11px] text-neutral-600 dark:text-[#94a0b8] break-words">
                    {rca.relatedErrors.map((errItem, i) => (
                      <li key={i}>• {errItem}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-5">
            <div className="space-y-2">
              <h3 className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                Confirmed observations (direct log facts)
              </h3>
              <ul className="space-y-2 text-xs leading-relaxed text-neutral-700 dark:text-[#c7d0e0]">
                {rca.confirmedObservations.map((obs, idx) => (
                  <li
                    key={idx}
                    className="border-b border-[#e3e7ed] dark:border-[#1e2430] pb-2 last:border-none last:pb-0"
                  >
                    {obs}
                  </li>
                ))}
              </ul>
            </div>

            <div className="space-y-2">
              <h3 className="text-xs font-semibold text-blue-700 dark:text-blue-400">
                Reasoned hypotheses (inferred)
              </h3>
              <ul className="space-y-2 text-xs leading-relaxed text-neutral-700 dark:text-[#c7d0e0]">
                {rca.hypotheses.map((hyp, idx) => (
                  <li
                    key={idx}
                    className="border-b border-[#e3e7ed] dark:border-[#1e2430] pb-2 last:border-none last:pb-0"
                  >
                    {hyp}
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {/* Supporting Log Evidence */}
          <div className="space-y-2.5 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-5">
            <h3 className="text-xs font-semibold text-neutral-900 dark:text-[#e6eaf2]">
              Supporting log evidence (verified against source lines)
            </h3>
            <div className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430] rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10]">
              {rca.supportingEvidence.length === 0 ? (
                <p className="p-4 text-xs text-neutral-500 dark:text-[#8693ab]">
                  No specific log lines verified for this investigation.
                </p>
              ) : (
                rca.supportingEvidence.map((ev, idx) => {
                  const meta =
                    SEVERITY_META[ev.level as keyof typeof SEVERITY_META] ??
                    SEVERITY_META.UNKNOWN;
                  return (
                    <div
                      key={`${ev.lineNumber}-${idx}`}
                      className="flex flex-wrap items-start justify-between gap-4 p-3.5"
                    >
                      <div className="space-y-1 min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                          <span className="font-semibold text-blue-600 dark:text-blue-400">
                            Line {ev.lineNumber}
                          </span>
                          <span className="text-neutral-400 dark:text-[#2f3747]">·</span>
                          <span className={meta.textClass}>{ev.level}</span>
                          {ev.service && (
                            <>
                              <span className="text-neutral-400 dark:text-[#2f3747]">·</span>
                              <span className="text-neutral-700 dark:text-[#c7d0e0]">
                                {ev.service}
                              </span>
                            </>
                          )}
                          <span className="text-neutral-400 dark:text-[#2f3747]">·</span>
                          <span className="text-neutral-500 dark:text-[#8693ab] tabular-nums">
                            {ev.timestamp}
                          </span>
                          {ev.sourceFormat && (
                            <>
                              <span className="text-neutral-400 dark:text-[#2f3747]">·</span>
                              <span className="text-neutral-500 dark:text-[#7a869e]">
                                {ev.sourceFormat}
                              </span>
                            </>
                          )}
                        </div>
                        <p className="font-mono text-xs text-neutral-800 dark:text-[#e6eaf2] break-words">
                          {ev.excerpt}
                        </p>
                        <p className="text-xs text-neutral-600 dark:text-[#94a0b8]">
                          {ev.relevance}
                        </p>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <CopyButton
                          text={ev.excerpt}
                          iconOnly
                          title={`Copy evidence from line ${ev.lineNumber}`}
                          ariaLabel={`Copy evidence from line ${ev.lineNumber}`}
                          successMessage={`Copied evidence line ${ev.lineNumber}`}
                          onNotify={onNotify}
                          className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] p-1.5 text-neutral-600 dark:text-[#94a0b8] transition-colors hover:border-blue-500 hover:text-neutral-900 dark:hover:text-white"
                        />
                        <button
                          type="button"
                          onClick={() => onInspectLine(ev.lineNumber)}
                          className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-2.5 py-1 font-mono text-xs text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 hover:text-blue-600 dark:hover:text-blue-400 whitespace-nowrap shrink-0"
                        >
                          Inspect L{ev.lineNumber}
                        </button>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </div>

          {/* Chronological Sequence of Events */}
          {rca.chronologicalSequence && rca.chronologicalSequence.length > 0 && (
            <div className="space-y-2.5 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-5">
              <h3 className="text-xs font-semibold text-neutral-900 dark:text-[#e6eaf2]">
                Chronological sequence &amp; causal links
              </h3>
              <ol className="space-y-2 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] p-3.5">
                {rca.chronologicalSequence.map((step, idx) => {
                  const meta =
                    SEVERITY_META[step.level as keyof typeof SEVERITY_META] ??
                    SEVERITY_META.UNKNOWN;
                  return (
                    <li
                      key={`${step.lineNumber}-${idx}`}
                      className="flex flex-wrap items-start justify-between gap-3 border-b border-[#e3e7ed] dark:border-[#1e2430] pb-2.5 last:border-none last:pb-0"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                          <span className="text-neutral-500 dark:text-[#7a869e]">
                            {idx + 1}.
                          </span>
                          <span className="font-semibold text-blue-600 dark:text-blue-400">
                            L{step.lineNumber}
                          </span>
                          <span className={meta.textClass}>{step.level}</span>
                          <span className="text-neutral-700 dark:text-[#c7d0e0]">
                            {step.service}
                          </span>
                          <span className="text-neutral-500 dark:text-[#8693ab] tabular-nums">
                            {step.timestamp}
                          </span>
                          <span
                            className={`text-[10px] px-1.5 py-0.5 rounded border ${
                              step.relationshipType === 'observed'
                                ? 'border-emerald-500/35 text-emerald-700 dark:text-emerald-300'
                                : 'border-blue-500/35 text-blue-700 dark:text-blue-300'
                            }`}
                          >
                            {step.relationshipType === 'observed' ? 'Observed link' : 'Hypothesis'}
                          </span>
                        </div>
                        <p className="font-mono text-xs text-neutral-800 dark:text-[#e6eaf2] break-words">
                          {step.event}
                        </p>
                        <p className="text-xs text-neutral-600 dark:text-[#94a0b8]">
                          {step.causalLink}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => onInspectLine(step.lineNumber)}
                        className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-2.5 py-1 font-mono text-xs text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 hover:text-blue-600 dark:hover:text-blue-400 whitespace-nowrap shrink-0"
                      >
                        Inspect L{step.lineNumber}
                      </button>
                    </li>
                  );
                })}
              </ol>
            </div>
          )}

          {/* Missing Information Required to Confirm Diagnosis */}
          {rca.missingInformation && rca.missingInformation.length > 0 && (
            <div className="space-y-2 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-5">
              <h3 className="text-xs font-semibold text-amber-700 dark:text-amber-400">
                Missing information required to confirm diagnosis
              </h3>
              <ul className="space-y-1.5 rounded-md border border-amber-500/25 bg-amber-500/5 p-3.5 text-xs leading-relaxed text-neutral-700 dark:text-[#c7d0e0]">
                {rca.missingInformation.map((gap, i) => (
                  <li key={i}>• {gap}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </CollapsibleSection>

      {/* Inline AI Follow-up Q&A */}
      <CollapsibleSection
        title="Ask follow-up questions"
        subtitle="Specialized log investigation assistant grounded in this analysis. Conversation stays isolated to this investigation and session."
        defaultOpen
        headerAction={
          <div className="flex items-center gap-2">
            {investigation.chatMessages.length > 0 && onClearChat && (
              <button
                type="button"
                onClick={onClearChat}
                disabled={chatSending}
                className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2.5 py-1 text-xs font-medium text-neutral-600 dark:text-[#94a0b8] transition-colors hover:border-red-500/60 hover:text-red-600 dark:hover:text-red-400 disabled:opacity-45"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Clear
              </button>
            )}
            <button
              type="button"
              onClick={onOpenAssistantDrawer}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-2.5 py-1 text-xs font-medium text-neutral-700 dark:text-[#c7d0e0] transition-colors hover:border-blue-500 hover:text-blue-600 dark:hover:text-blue-400"
            >
              <MessageSquare className="h-3.5 w-3.5" />
              Pop out drawer
            </button>
          </div>
        }
      >
        <div className="space-y-4">
          {investigation.chatMessages.length === 0 ? (
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {starterQuestions.map((q) => (
                <button
                  key={q}
                  type="button"
                  disabled={chatSending}
                  onClick={() => onSendQuestion(q)}
                  className="rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] px-3.5 py-2.5 text-left text-xs text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 hover:text-neutral-950 dark:hover:text-white disabled:opacity-50"
                >
                  {q}
                </button>
              ))}
            </div>
          ) : (
            <div className="space-y-3.5 max-h-[460px] overflow-y-auto pr-1">
              {investigation.chatMessages.map((msg: ChatMessage) => (
                <AssistantMessageCard
                  key={msg.id}
                  message={msg}
                  isLatestAssistant={msg.id === lastAssistantId}
                  sending={chatSending}
                  maxBubbleWidth="max-w-[90%]"
                  onInspectLine={onInspectLine}
                  onAskFollowUp={onSendQuestion}
                  onOpenRelatedInvestigation={onOpenInvestigation}
                  onNotify={onNotify}
                />
              ))}
            </div>
          )}

          {chatSending && (
            <div className="max-w-[80%] rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] p-3.5 space-y-2 animate-pulse">
              <div className="h-2.5 w-28 rounded bg-neutral-200 dark:bg-[#232936]" />
              <div className="h-2.5 w-full rounded bg-neutral-200 dark:bg-[#232936]" />
              <div className="h-2.5 w-2/3 rounded bg-neutral-200 dark:bg-[#232936]" />
            </div>
          )}

          {chatError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-md border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-700 dark:text-red-300"
            >
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-600 dark:text-red-400" />
              <span>{chatError}</span>
            </div>
          )}

          <form onSubmit={handleChatSubmit} className="flex items-center gap-2">
            <input
              ref={chatInputRef}
              type="text"
              value={questionInput}
              onChange={(e) => setQuestionInput(e.target.value)}
              placeholder="Ask why an error occurred, what preceded it, or how to fix it..."
              aria-label="Ask a follow-up question about this investigation"
              className="flex-1 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#0a0c10] px-3 py-2 text-xs text-neutral-900 dark:text-[#e6eaf2] placeholder:text-neutral-400 dark:placeholder:text-[#7a869e] focus:border-blue-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={!questionInput.trim() || chatSending}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 disabled:opacity-45 whitespace-nowrap shrink-0"
            >
              <Send className="h-3.5 w-3.5" />
              Ask
            </button>
          </form>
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
            <SeverityDistributionChart
              counts={summary.severityCounts}
              total={summary.totalEntries}
              onSelectLevel={onOpenExplorerWithLevel}
            />
          </div>
        </div>
      </CollapsibleSection>

      {/* Recurring Error Clusters */}
      {errorClusters.length > 0 && (() => {
        const critClusters = errorClusters.filter((c) => (c.severityCategory ?? (c.level === 'CRITICAL' || c.level === 'FATAL' ? 'critical' : c.level === 'ERROR' ? 'error' : 'warning')) === 'critical');
        const errClusters = errorClusters.filter((c) => (c.severityCategory ?? (c.level === 'ERROR' ? 'error' : c.level === 'WARNING' ? 'warning' : 'critical')) === 'error');
        const warnClusters = errorClusters.filter((c) => (c.severityCategory ?? (c.level === 'WARNING' ? 'warning' : c.level === 'ERROR' ? 'error' : 'critical')) === 'warning');
        const visibleClusters =
          clusterCategory === 'critical'
            ? critClusters
            : clusterCategory === 'error'
              ? errClusters
              : clusterCategory === 'warning'
                ? warnClusters
                : errorClusters;
        return (
          <CollapsibleSection
            title={`Recurring patterns & duplicates (${errorClusters.length})`}
            subtitle={
              summary.duplicateSummary
                ? `${summary.duplicateSummary.exactDuplicateEvents} exact duplicate(s) · ${critClusters.length} critical · ${errClusters.length} error · ${warnClusters.length} warning`
                : 'Grouped via TF-IDF template similarity.'
            }
            defaultOpen={false}
          >
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter patterns by severity category">
                {[
                  { id: 'all' as const, label: `All (${errorClusters.length})` },
                  { id: 'critical' as const, label: `Critical (${critClusters.length})` },
                  { id: 'error' as const, label: `Errors (${errClusters.length})` },
                  { id: 'warning' as const, label: `Warnings (${warnClusters.length})` },
                ].map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    aria-pressed={clusterCategory === tab.id}
                    onClick={() => setClusterCategory(tab.id)}
                    className={`rounded-md border px-2.5 py-1 font-mono text-[11px] transition-colors ${
                      clusterCategory === tab.id
                        ? 'border-blue-500 bg-blue-500/12 text-blue-700 dark:text-blue-300'
                        : 'border-[#e3e7ed] dark:border-[#232936] text-neutral-600 dark:text-[#94a0b8] hover:border-neutral-400 dark:hover:border-[#2f3747]'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {visibleClusters.length === 0 ? (
                <p className="text-xs text-neutral-500 dark:text-[#8693ab]">
                  No {clusterCategory} clusters detected in this investigation.
                </p>
              ) : (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {visibleClusters.slice(0, 10).map((cluster) => {
                    const meta = SEVERITY_META[cluster.level] ?? SEVERITY_META.UNKNOWN;
                    return (
                      <div
                        key={cluster.id}
                        className="rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] p-3.5 space-y-1.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                          <span className={`font-semibold ${meta.textClass}`}>
                            {cluster.level} · {cluster.count}x ({cluster.percentage}%)
                          </span>
                          <span className="text-neutral-500 dark:text-[#7a869e]">
                            {cluster.isExactDuplicate && cluster.exactDuplicateCount
                              ? `${cluster.exactDuplicateCount}× exact duplicate`
                              : cluster.similarityGroup}
                          </span>
                        </div>
                        <p className="font-mono text-xs text-neutral-800 dark:text-[#e6eaf2] break-words">
                          {cluster.sampleMessage.slice(0, 160)}
                        </p>
                        <div className="flex items-center justify-between gap-2 pt-0.5">
                          <div className="flex items-center gap-2">
                            {cluster.sampleLines[0] ? (
                              <button
                                type="button"
                                onClick={() => onInspectLine(cluster.sampleLines[0])}
                                className="font-mono text-[11px] text-blue-600 dark:text-blue-400 hover:underline"
                              >
                                Inspect Line {cluster.sampleLines[0]} →
                              </button>
                            ) : null}
                            {cluster.hasStackTrace && (
                              <span className="font-mono text-[10px] text-neutral-500 dark:text-[#7a869e]">
                                [stack trace]
                              </span>
                            )}
                          </div>
                          <CopyButton
                            text={cluster.sampleMessage}
                            label="Copy"
                            successMessage="Error pattern copied"
                            onNotify={onNotify}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </CollapsibleSection>
        );
      })()}

      {/* Recommendations */}
      <CollapsibleSection
        title="Debugging steps and recommendations"
        subtitle="Prioritized, log-specific verification steps and remediation guidance."
        defaultOpen
      >
        <div className="space-y-4">
          {rca.debuggingSteps && rca.debuggingSteps.length > 0 && (
            <div className="rounded-md border border-blue-500/25 bg-blue-500/5 p-3.5 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold text-blue-700 dark:text-blue-300">
                  Recommended debugging steps
                </h3>
                <CopyButton
                  text={rca.debuggingSteps.map((s, i) => `${i + 1}. ${s}`).join('\n')}
                  label="Copy steps"
                  successMessage="Debugging steps copied"
                  onNotify={onNotify}
                />
              </div>
              <ol className="space-y-1 text-xs text-neutral-800 dark:text-[#e6eaf2] list-decimal list-inside">
                {rca.debuggingSteps.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ol>
            </div>
          )}

          {rca.recommendations.map((rec, idx) => (
            <div
              key={idx}
              className="rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] p-4 space-y-3"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <h3 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
                    {idx + 1}. {rec.title}
                  </h3>
                  <p className="mt-1 text-xs leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
                    {rec.explanation}
                  </p>
                </div>
                <CopyButton
                  text={[
                    `${idx + 1}. ${rec.title}`,
                    rec.explanation,
                    '',
                    'Debugging steps:',
                    ...rec.debuggingSteps.map((s) => `- ${s}`),
                    '',
                    'Possible solutions:',
                    ...rec.possibleSolutions.map((s) => `- ${s}`),
                    '',
                    'Prevention:',
                    ...rec.preventionSteps.map((s) => `- ${s}`),
                  ].join('\n')}
                  label="Copy"
                  successMessage={`Copied recommendation ${idx + 1}`}
                  onNotify={onNotify}
                />
              </div>
              <div className="grid grid-cols-1 gap-4 md:grid-cols-3 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-3">
                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-blue-600 dark:text-blue-400">
                    Debugging steps
                  </p>
                  <ul className="space-y-1 text-xs text-neutral-700 dark:text-[#c7d0e0]">
                    {rec.debuggingSteps.map((step, i) => (
                      <li key={i}>• {step}</li>
                    ))}
                  </ul>
                </div>
                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                    Possible solutions
                  </p>
                  <ul className="space-y-1 text-xs text-neutral-700 dark:text-[#c7d0e0]">
                    {rec.possibleSolutions.map((sol, i) => (
                      <li key={i}>• {sol}</li>
                    ))}
                  </ul>
                </div>
                <div className="space-y-1.5">
                  <p className="text-xs font-semibold text-neutral-900 dark:text-[#e6eaf2]">
                    Prevention
                  </p>
                  <ul className="space-y-1 text-xs text-neutral-700 dark:text-[#c7d0e0]">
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
          <div className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
            {timelineEvents.slice(0, 10).map((ev) => {
              const meta = SEVERITY_META[ev.level] ?? SEVERITY_META.UNKNOWN;
              return (
                <button
                  key={ev.lineNumber}
                  type="button"
                  onClick={() => onInspectLine(ev.lineNumber)}
                  className="flex w-full items-center justify-between gap-4 py-2 text-left text-xs font-mono transition-colors hover:text-blue-500"
                >
                  <span className="truncate text-neutral-800 dark:text-[#e6eaf2]">
                    <span className="mr-2 text-neutral-500 dark:text-[#7a869e]">
                      L{ev.lineNumber}
                    </span>
                    <span className={`mr-2 ${meta.textClass}`}>{ev.level}</span>
                    {ev.message}
                  </span>
                  <span className="text-blue-600 dark:text-blue-400 shrink-0">
                    Context →
                  </span>
                </button>
              );
            })}
          </div>
        </CollapsibleSection>
      )}
    </div>
  );
}
