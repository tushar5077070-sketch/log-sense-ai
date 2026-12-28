import { AlertTriangle, History } from 'lucide-react';
import type { ChatMessage, InvestigationRecord } from '../types/logsense';
import { CopyButton } from './ui/CopyButton';
import { FormattedMarkdown, SEVERITY_META } from './ui/DesignSystem';

/**
 * Generates contextual starter investigation questions grounded in the actual
 * analysed log (services, error codes, trace IDs, and first failure).
 */
export function buildStarterQuestions(investigation: InvestigationRecord): string[] {
  const { summary, logEntries, errorClusters } = investigation;
  const topService = summary.services.find((s) => s.errorCount > 0)?.name;
  const hasDb = logEntries.some((e) =>
    /database|postgres|mysql|sql|connection pool/i.test(e.message)
  );
  const questions: string[] = [
    'Why did this error occur?',
    'Which service failed first?',
    hasDb
      ? 'What caused the database connection failure?'
      : topService
        ? `What errors occurred in ${topService}?`
        : 'Are these errors related?',
    'Have we seen this issue before?',
    'What should I investigate next?',
    'What is the safest way to fix this issue?',
  ];
  if (errorClusters.length > 1 && hasDb) {
    questions.splice(3, 0, 'Are these errors related?');
  }
  return Array.from(new Set(questions)).slice(0, 6);
}

interface AssistantMessageCardProps {
  message: ChatMessage;
  isLatestAssistant: boolean;
  sending: boolean;
  maxBubbleWidth?: string;
  onInspectLine: (lineNumber: number) => void;
  onAskFollowUp: (question: string) => void;
  onOpenRelatedInvestigation?: (id: string) => void;
  onNotify?: (
    variant: 'success' | 'error' | 'info',
    title: string,
    description?: string
  ) => void;
}

export function AssistantMessageCard({
  message,
  isLatestAssistant,
  sending,
  maxBubbleWidth = 'max-w-[92%]',
  onInspectLine,
  onAskFollowUp,
  onOpenRelatedInvestigation,
  onNotify,
}: AssistantMessageCardProps) {
  if (message.role === 'user') {
    return (
      <div className="flex flex-col items-end">
        <div
          className={`${maxBubbleWidth} rounded-lg bg-blue-600 px-3.5 py-2.5 text-xs leading-relaxed text-white`}
        >
          <div className="whitespace-pre-wrap break-words">{message.content}</div>
        </div>
        <div className="mt-1 font-mono text-[10px] text-neutral-500 dark:text-[#7a869e]">
          You · {new Date(message.createdAt).toLocaleTimeString()}
        </div>
      </div>
    );
  }

  const unanswerable = message.answerable === false;
  const snippets = message.evidenceSnippets ?? [];
  const related = message.relatedInvestigations ?? [];
  const followUps = isLatestAssistant ? (message.suggestedFollowUps ?? []) : [];

  return (
    <div className="flex flex-col items-start space-y-2">
      <div
        className={`${maxBubbleWidth} rounded-lg border px-3.5 py-2.5 text-xs leading-relaxed space-y-2.5 ${
          unanswerable
            ? 'border-amber-500/40 bg-amber-500/5 text-neutral-800 dark:text-[#e6eaf2]'
            : 'border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] text-neutral-800 dark:text-[#e6eaf2]'
        }`}
      >
        {unanswerable && (
          <div className="flex items-start gap-1.5 rounded border border-amber-500/35 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-800 dark:text-amber-200">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
            <span>
              <strong className="font-medium">Not fully answerable from these logs</strong>
              {message.missingEvidence ? ` — ${message.missingEvidence}` : ''}
            </span>
          </div>
        )}

        <FormattedMarkdown content={message.content} />

        {/* Inline Verified Source Log Evidence */}
        {snippets.length > 0 && (
          <div className="space-y-1.5 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-2">
            <p className="text-[10px] font-medium text-neutral-500 dark:text-[#8693ab]">
              Referenced log entries
            </p>
            <div className="space-y-1.5">
              {snippets.map((sn) => {
                const meta =
                  SEVERITY_META[sn.level as keyof typeof SEVERITY_META] ??
                  SEVERITY_META.UNKNOWN;
                return (
                  <button
                    key={sn.lineNumber}
                    type="button"
                    onClick={() => onInspectLine(sn.lineNumber)}
                    className="block w-full rounded border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] px-2.5 py-1.5 text-left font-mono text-[10.5px] transition-colors hover:border-blue-500"
                  >
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-blue-600 dark:text-blue-400">
                        L{sn.lineNumber}
                      </span>
                      <span className={meta.textClass}>{sn.level}</span>
                      <span className="text-neutral-600 dark:text-[#94a0b8]">
                        {sn.service}
                      </span>
                      <span className="text-neutral-400 dark:text-[#6f7b92] tabular-nums">
                        {sn.timestamp}
                      </span>
                    </div>
                    <p className="mt-0.5 truncate text-neutral-800 dark:text-[#d5dce8]">
                      {sn.excerpt}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* Same-session Related Past Investigations */}
        {related.length > 0 && (
          <div className="space-y-1.5 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-2">
            <p className="flex items-center gap-1 text-[10px] font-medium text-neutral-500 dark:text-[#8693ab]">
              <History className="h-3 w-3" />
              Matching investigations in this session
            </p>
            <div className="space-y-1">
              {related.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onOpenRelatedInvestigation?.(item.id)}
                  disabled={!onOpenRelatedInvestigation}
                  className="block w-full rounded border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] px-2.5 py-1.5 text-left text-[11px] transition-colors hover:border-blue-500 disabled:cursor-default"
                >
                  <div className="flex items-center justify-between gap-2 font-mono">
                    <span className="truncate text-blue-600 dark:text-blue-400">
                      {item.fileName}
                    </span>
                    <span className="shrink-0 text-[10px] text-neutral-500 dark:text-[#7a869e]">
                      {new Date(item.createdAt).toLocaleDateString()}
                    </span>
                  </div>
                  <p className="mt-0.5 text-[10.5px] text-neutral-600 dark:text-[#94a0b8]">
                    {item.similarityNote}
                  </p>
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Quick Line Citation Jump Links */}
        {message.citations && message.citations.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-2">
            <span className="text-[11px] text-neutral-500 dark:text-[#8693ab]">
              Jump:
            </span>
            {message.citations.map((line) => (
              <button
                key={line}
                type="button"
                onClick={() => onInspectLine(line)}
                className="rounded border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-1.5 py-0.5 font-mono text-[11px] text-blue-600 dark:text-blue-400 transition-colors hover:border-blue-500"
              >
                L{line}
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="flex items-center gap-2 font-mono text-[10px] text-neutral-500 dark:text-[#7a869e]">
        <span>
          {message.mode === 'gemini' ? 'Gemini' : 'Local Rules'} ·{' '}
          {new Date(message.createdAt).toLocaleTimeString()}
        </span>
        <CopyButton
          text={message.content}
          label="Copy"
          successMessage="Assistant reply copied"
          onNotify={onNotify}
          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-sans text-[10px] text-neutral-500 dark:text-[#8693ab] transition-colors hover:bg-neutral-200/70 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white"
        />
      </div>

      {/* Contextual Follow-up Suggestions */}
      {followUps.length > 0 && (
        <div className="flex flex-wrap gap-1.5 pt-0.5">
          {followUps.map((q) => (
            <button
              key={q}
              type="button"
              disabled={sending}
              onClick={() => onAskFollowUp(q)}
              className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-2.5 py-1 text-left text-[11px] text-neutral-700 dark:text-[#c7d0e0] transition-colors hover:border-blue-500 hover:text-blue-700 dark:hover:text-blue-300 disabled:opacity-50"
            >
              {q}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
