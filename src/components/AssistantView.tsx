import { useState, type FormEvent } from 'react';
import { Send } from 'lucide-react';
import type { ChatMessage, InvestigationRecord } from '../types/logsense';

interface AssistantViewProps {
  investigation: InvestigationRecord | null;
  sending: boolean;
  onSendQuestion: (question: string) => void;
  onInspectLine: (lineNumber: number) => void;
  onNavigateUpload: () => void;
}

const SUGGESTED_QUESTIONS = [
  'Why did my application crash?',
  'What is the most frequent error?',
  'Which error occurred first?',
  'Are these errors connected?',
  'What should I investigate first?',
];

export function AssistantView({
  investigation,
  sending,
  onSendQuestion,
  onInspectLine,
  onNavigateUpload,
}: AssistantViewProps) {
  const [input, setInput] = useState('');

  if (!investigation) {
    return (
      <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-10 text-center space-y-3">
        <h2 className="text-base font-semibold text-white">No Active Log Investigation</h2>
        <p className="text-xs text-slate-400">
          Upload a log file or select a previous investigation to ask grounded questions about its events.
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

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed || sending) return;
    onSendQuestion(trimmed);
    setInput('');
  };

  return (
    <div className="grid grid-cols-1 gap-6 xl:grid-cols-4">
      <div className="xl:col-span-3 flex h-[640px] flex-col rounded-xl border border-slate-800 bg-[#0f1624] overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-3.5 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-white">Interactive Log Assistant</h2>
            <p className="text-xs text-slate-400">
              Answers are grounded strictly in <span className="font-mono text-slate-200">{investigation.fileName}</span>
            </p>
          </div>
          <span className="font-mono text-xs tabular-nums text-slate-400">
            {investigation.summary.totalEntries} log lines indexed
          </span>
        </div>

        {/* Message Stream */}
        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {investigation.chatMessages.length === 0 ? (
            <div className="space-y-4 py-8">
              <p className="text-sm text-slate-300">
                Ask any question about this log file. LogSense AI cites specific line numbers so you can verify every claim in Log Explorer.
              </p>
              <div className="flex flex-wrap gap-2">
                {SUGGESTED_QUESTIONS.map((q) => (
                  <button
                    key={q}
                    type="button"
                    disabled={sending}
                    onClick={() => onSendQuestion(q)}
                    className="rounded-lg border border-slate-700 bg-[#0b111d] px-3 py-2 text-xs text-slate-200 transition-colors hover:border-blue-500 hover:text-white disabled:opacity-50"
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
                      : 'border border-slate-800 bg-[#0b111d] text-slate-200'
                  }`}
                >
                  <div className="whitespace-pre-wrap">{msg.content}</div>
                  {msg.role === 'assistant' && msg.citations && msg.citations.length > 0 && (
                    <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-800 pt-2.5">
                      <span className="text-[11px] text-slate-400">Cited Lines:</span>
                      {msg.citations.map((line) => (
                        <button
                          key={line}
                          type="button"
                          onClick={() => onInspectLine(line)}
                          className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-blue-400 hover:border-blue-500 hover:text-blue-300"
                        >
                          Line {line}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
                <span className="mt-1 font-mono text-[10px] text-slate-500">
                  {msg.role === 'user' ? 'You' : msg.mode === 'gemini' ? 'LogSense AI (Gemini)' : 'LogSense AI (Local Rules)'} ·{' '}
                  {new Date(msg.createdAt).toLocaleTimeString()}
                </span>
              </div>
            ))
          )}
          {sending && (
            <div className="text-xs text-slate-400 font-mono">
              Inspecting log evidence and generating response...
            </div>
          )}
        </div>

        {/* Input Form */}
        <form
          onSubmit={handleSubmit}
          className="border-t border-slate-800 bg-[#0b111d] p-3 flex items-center gap-2"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask why an error happened, which service failed first, or whether events are connected..."
            className="flex-1 rounded-lg border border-slate-700 bg-[#0f1624] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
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
      <div className="rounded-xl border border-slate-800 bg-[#0f1624] p-5 space-y-4 h-fit">
        <div>
          <h3 className="text-sm font-semibold text-white">Suggested Prompts</h3>
          <p className="mt-1 text-xs text-slate-400">
            Click a question to inspect specific failure mechanics.
          </p>
        </div>
        <div className="space-y-2">
          {SUGGESTED_QUESTIONS.map((q) => (
            <button
              key={q}
              type="button"
              disabled={sending}
              onClick={() => onSendQuestion(q)}
              className="w-full rounded-lg border border-slate-800 bg-[#0b111d] px-3 py-2 text-left text-xs text-slate-300 transition-colors hover:border-blue-500 hover:text-white disabled:opacity-50"
            >
              {q}
            </button>
          ))}
        </div>

        <div className="border-t border-slate-800 pt-4 space-y-1.5 text-xs text-slate-400">
          <p className="font-medium text-slate-200">Active Context</p>
          <p className="font-mono text-[11px] truncate">{investigation.fileName}</p>
          <p className="font-mono text-[11px] tabular-nums">
            {investigation.summary.severityCounts.ERROR} errors ·{' '}
            {investigation.summary.severityCounts.CRITICAL +
              investigation.summary.severityCounts.FATAL}{' '}
            critical/fatal
          </p>
        </div>
      </div>
    </div>
  );
}
