import { useState, type FormEvent } from 'react';
import { AlertCircle, Send, Sparkles } from 'lucide-react';
import type { ChatMessage, InvestigationRecord } from '../types/logsense';

interface AssistantViewProps {
  investigation: InvestigationRecord | null;
  sending: boolean;
  chatError: string | null;
  onSendQuestion: (question: string) => void;
  onInspectLine: (lineNumber: number) => void;
  onNavigateUpload: () => void;
}

const SUGGESTED_QUESTIONS = [
  'Why did this incident occur?',
  'What happened immediately before the failure?',
  'Which errors are related?',
  'What should I investigate first?',
  'How can I prevent this issue?',
];

export function AssistantView({
  investigation,
  sending,
  chatError,
  onSendQuestion,
  onInspectLine,
  onNavigateUpload,
}: AssistantViewProps) {
  const [input, setInput] = useState('');

  if (!investigation) {
    return (
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-10 text-center space-y-3 shadow-xs dark:shadow-none">
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">
          No Active Log Investigation
        </h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Upload a log file or select a previous investigation to ask grounded questions about its events.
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

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed || sending) return;
    onSendQuestion(trimmed);
    setInput('');
  };

  const serviceFollowUp =
    investigation.summary.services[0]?.name
      ? `What failed inside ${investigation.summary.services[0].name}?`
      : null;

  const followUpPrompts = [
    ...(serviceFollowUp ? [serviceFollowUp] : []),
    'Which log lines prove the root cause?',
    'Are there any warning signals before the crash?',
  ];

  return (
    <div className="grid grid-cols-1 gap-6 xl:grid-cols-4">
      <div className="xl:col-span-3 flex h-[660px] flex-col rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] overflow-hidden shadow-xs dark:shadow-none">
        <div className="border-b border-slate-200 dark:border-slate-800 px-5 py-3.5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-blue-600/15 to-purple-600/15 dark:from-blue-600/30 dark:to-purple-600/30 border border-purple-500/30 text-purple-600 dark:text-purple-300">
              <Sparkles className="h-3.5 w-3.5" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Contextual AI Assistant
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Grounded in{' '}
                <span className="font-mono text-slate-800 dark:text-slate-200">
                  {investigation.fileName}
                </span>
              </p>
            </div>
          </div>
          <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
            {investigation.summary.totalEntries} entries · {investigation.errorClusters.length} clusters
          </span>
        </div>

        {/* Conversation Stream */}
        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {investigation.chatMessages.length === 0 ? (
            <div className="space-y-4 py-6">
              <p className="text-sm text-slate-600 dark:text-slate-300">
                Ask any question about this investigation. Every response is grounded in the uploaded log entries and cites exact line numbers so you can inspect the original evidence.
              </p>
              <div className="flex flex-wrap gap-2">
                {SUGGESTED_QUESTIONS.map((q) => (
                  <button
                    key={q}
                    type="button"
                    disabled={sending}
                    onClick={() => onSendQuestion(q)}
                    className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0b111d] px-3 py-2 text-xs text-slate-700 dark:text-slate-200 transition-colors hover:border-blue-500 hover:text-slate-900 dark:hover:text-white disabled:opacity-50"
                  >
                    {q}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            investigation.chatMessages.map((msg: ChatMessage) => (
              <div
                key={msg.id}
                className={`flex flex-col ${
                  msg.role === 'user' ? 'items-end' : 'items-start'
                }`}
              >
                <div
                  className={`max-w-3xl rounded-xl px-4 py-3 text-sm leading-relaxed ${
                    msg.role === 'user'
                      ? 'bg-blue-600 text-white'
                      : 'border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] text-slate-800 dark:text-slate-200'
                  }`}
                >
                  <div className="whitespace-pre-wrap">{msg.content}</div>
                  {msg.role === 'assistant' && msg.citations && msg.citations.length > 0 && (
                    <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-200 dark:border-slate-800 pt-2.5">
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        Evidence References:
                      </span>
                      {msg.citations.map((line) => (
                        <button
                          key={line}
                          type="button"
                          onClick={() => onInspectLine(line)}
                          className="rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-blue-600 dark:text-blue-400 hover:border-blue-500 hover:text-blue-500 dark:hover:text-blue-300"
                        >
                          Line {line} →
                        </button>
                      ))}
                    </div>
                  )}
                </div>
                <span className="mt-1 font-mono text-[10px] text-slate-500">
                  {msg.role === 'user'
                    ? 'You'
                    : msg.mode === 'gemini'
                      ? 'LogSense AI (Gemini)'
                      : 'LogSense AI (Local Rules)'}{' '}
                  · {new Date(msg.createdAt).toLocaleTimeString()}
                </span>
              </div>
            ))
          )}

          {sending && (
            <div className="max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] p-4 space-y-2 animate-pulse">
              <div className="h-3 w-36 rounded bg-slate-200 dark:bg-slate-800" />
              <div className="h-3 w-full rounded bg-slate-200 dark:bg-slate-800" />
              <div className="h-3 w-4/5 rounded bg-slate-200 dark:bg-slate-800" />
            </div>
          )}

          {chatError && (
            <div className="flex items-center gap-2 rounded-lg border border-red-500/40 bg-red-50 dark:bg-red-500/10 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-200">
              <AlertCircle className="h-4 w-4 shrink-0 text-red-600 dark:text-red-400" />
              <span>{chatError}</span>
            </div>
          )}

          {!sending && investigation.chatMessages.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 pt-2">
              <span className="text-[11px] text-slate-500">Follow-up:</span>
              {followUpPrompts.map((prompt) => (
                <button
                  key={prompt}
                  type="button"
                  onClick={() => onSendQuestion(prompt)}
                  className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] px-2.5 py-1 text-[11px] text-slate-700 dark:text-slate-300 hover:border-blue-500 hover:text-slate-900 dark:hover:text-white"
                >
                  {prompt}
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Input Form */}
        <form
          onSubmit={handleSubmit}
          className="border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] p-3 flex items-center gap-2"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask why this incident occurred, what happened before the crash, or what to check first..."
            className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0f1624] px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={!input.trim() || sending}
            className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-blue-500 disabled:opacity-45 whitespace-nowrap shrink-0"
          >
            <Send className="h-4 w-4" />
            Ask
          </button>
        </form>
      </div>

      {/* Side Context Prompts */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0f1624] p-5 space-y-4 h-fit shadow-xs dark:shadow-none">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
            Suggested Questions
          </h3>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Click a prompt to query the active log dossier.
          </p>
        </div>
        <div className="space-y-2">
          {SUGGESTED_QUESTIONS.map((q) => (
            <button
              key={q}
              type="button"
              disabled={sending}
              onClick={() => onSendQuestion(q)}
              className="w-full rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0b111d] px-3 py-2 text-left text-xs text-slate-700 dark:text-slate-300 transition-colors hover:border-blue-500 hover:text-slate-900 dark:hover:text-white disabled:opacity-50"
            >
              {q}
            </button>
          ))}
        </div>

        <div className="border-t border-slate-200 dark:border-slate-800 pt-4 space-y-1.5 text-xs text-slate-500 dark:text-slate-400">
          <p className="font-medium text-slate-800 dark:text-slate-200">Investigation Context</p>
          <p className="font-mono text-[11px] truncate text-slate-700 dark:text-slate-300">
            {investigation.fileName}
          </p>
          <p className="font-mono text-[11px] tabular-nums">
            {investigation.summary.severityCounts.ERROR} errors ·{' '}
            {investigation.summary.severityCounts.CRITICAL +
              investigation.summary.severityCounts.FATAL}{' '}
            critical/fatal
          </p>
          <p className="text-[11px] capitalize text-slate-500 dark:text-slate-400">
            Status: {investigation.status}
          </p>
        </div>
      </div>
    </div>
  );
}
