import { useEffect, useRef, useState, type FormEvent } from 'react';
import { AlertCircle, MessageSquare, Send, X } from 'lucide-react';
import type { ChatMessage, InvestigationRecord } from '../types/logsense';
import { CopyButton } from './ui/CopyButton';
import { FormattedMarkdown } from './ui/DesignSystem';

interface AssistantDrawerProps {
  open: boolean;
  investigation: InvestigationRecord | null;
  sending: boolean;
  chatError: string | null;
  draftPrompt: string | null;
  onClearDraft: () => void;
  onClose: () => void;
  onSendQuestion: (question: string) => void;
  onInspectLine: (lineNumber: number) => void;
  onNavigateUpload: () => void;
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

const SUGGESTED_QUESTIONS = [
  'Why did this incident occur?',
  'What happened right before the first error?',
  'Which errors are related?',
  'What should I check first?',
];

export function AssistantDrawer({
  open,
  investigation,
  sending,
  chatError,
  draftPrompt,
  onClearDraft,
  onClose,
  onSendQuestion,
  onInspectLine,
  onNavigateUpload,
  onNotify,
}: AssistantDrawerProps) {
  const [input, setInput] = useState('');
  const inputRef = useRef<HTMLInputElement | null>(null);
  const streamEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (draftPrompt) {
      setInput(draftPrompt);
      onClearDraft();
    }
  }, [draftPrompt, onClearDraft]);

  useEffect(() => {
    if (!open) return;
    const timer = setTimeout(() => inputRef.current?.focus(), 60);
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('keydown', onKeyDown, true);
    };
  }, [open, onClose]);

  useEffect(() => {
    if (open) {
      streamEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
    }
  }, [open, investigation?.chatMessages.length, sending]);

  if (!open) return null;

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed || sending || !investigation) return;
    onSendQuestion(trimmed);
    setInput('');
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label="AI Assistant Drawer"
    >
      {/* Backdrop */}
      <button
        type="button"
        aria-label="Close AI Assistant drawer"
        onClick={onClose}
        className="fixed inset-0 bg-black/50 dark:bg-black/65 transition-opacity"
      />

      {/* Drawer Panel */}
      <aside className="animate-drawer-in relative z-10 flex h-full w-full max-w-md flex-col border-l border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-[#e3e7ed] dark:border-[#1e2430] px-5 py-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <MessageSquare className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
              <h2 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
                AI Assistant
              </h2>
            </div>
            {investigation ? (
              <p className="mt-0.5 truncate font-mono text-[11px] text-neutral-500 dark:text-[#8693ab]">
                {investigation.fileName} · {investigation.summary.totalEntries} entries
              </p>
            ) : (
              <p className="mt-0.5 text-[11px] text-neutral-500 dark:text-[#8693ab]">
                Load an investigation to ask grounded questions
              </p>
            )}
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close AI Assistant"
            title="Close (Esc)"
            className="rounded-md p-1.5 text-neutral-500 dark:text-[#8693ab] transition-colors hover:bg-neutral-100 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        {!investigation ? (
          <div className="flex flex-1 flex-col items-center justify-center p-8 text-center space-y-3">
            <p className="font-display text-sm font-medium text-neutral-900 dark:text-white">
              No active investigation
            </p>
            <p className="text-xs leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
              Upload a log file or select a saved incident to ask questions grounded in its exact log lines.
            </p>
            <button
              type="button"
              onClick={() => {
                onClose();
                onNavigateUpload();
              }}
              className="rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500"
            >
              Upload logs
            </button>
          </div>
        ) : (
          <>
            <div className="flex-1 overflow-y-auto px-5 py-4 space-y-4">
              {investigation.chatMessages.length === 0 ? (
                <div className="space-y-4 py-2">
                  <p className="text-xs leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
                    Ask follow-up questions without leaving your investigation. Responses reference exact line numbers so you can jump straight into the context panel.
                  </p>
                  <div className="space-y-2">
                    <p className="text-[11px] font-medium text-neutral-500 dark:text-[#8693ab]">
                      Suggested questions
                    </p>
                    {SUGGESTED_QUESTIONS.map((q) => (
                      <button
                        key={q}
                        type="button"
                        disabled={sending}
                        onClick={() => onSendQuestion(q)}
                        className="block w-full rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] px-3 py-2 text-left text-xs text-neutral-800 dark:text-[#e6eaf2] transition-colors hover:border-blue-500 hover:text-neutral-950 dark:hover:text-white disabled:opacity-50"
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
                      className={`max-w-[92%] rounded-lg px-3.5 py-2.5 text-xs leading-relaxed ${
                        msg.role === 'user'
                          ? 'bg-blue-600 text-white'
                          : 'border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] text-neutral-800 dark:text-[#e6eaf2]'
                      }`}
                    >
                      {msg.role === 'assistant' ? (
                        <FormattedMarkdown content={msg.content} />
                      ) : (
                        <div className="whitespace-pre-wrap break-words">{msg.content}</div>
                      )}
                      {msg.role === 'assistant' &&
                        msg.citations &&
                        msg.citations.length > 0 && (
                          <div className="mt-2.5 flex flex-wrap items-center gap-1.5 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-2">
                            <span className="text-[11px] text-neutral-500 dark:text-[#8693ab]">
                              Lines:
                            </span>
                            {msg.citations.map((line) => (
                              <button
                                key={line}
                                type="button"
                                onClick={() => {
                                  onInspectLine(line);
                                  onClose();
                                }}
                                className="rounded border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-1.5 py-0.5 font-mono text-[11px] text-blue-600 dark:text-blue-400 transition-colors hover:border-blue-500"
                              >
                                L{line}
                              </button>
                            ))}
                          </div>
                        )}
                    </div>
                    <div className="mt-1 flex items-center gap-2 font-mono text-[10px] text-neutral-500 dark:text-[#7a869e]">
                      <span>
                        {msg.role === 'user'
                          ? 'You'
                          : msg.mode === 'gemini'
                            ? 'Gemini'
                            : 'Local Rules'}{' '}
                        · {new Date(msg.createdAt).toLocaleTimeString()}
                      </span>
                      {msg.role === 'assistant' && (
                        <CopyButton
                          text={msg.content}
                          label="Copy"
                          successMessage="Assistant reply copied"
                          onNotify={onNotify}
                          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-sans text-[10px] text-neutral-500 dark:text-[#8693ab] transition-colors hover:bg-neutral-200/70 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white"
                        />
                      )}
                    </div>
                  </div>
                ))
              )}

              {sending && (
                <div className="max-w-[85%] rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] p-3.5 space-y-2 animate-pulse">
                  <div className="h-2.5 w-28 rounded bg-neutral-200 dark:bg-[#232936]" />
                  <div className="h-2.5 w-full rounded bg-neutral-200 dark:bg-[#232936]" />
                  <div className="h-2.5 w-3/4 rounded bg-neutral-200 dark:bg-[#232936]" />
                </div>
              )}

              {chatError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2.5 text-xs text-red-700 dark:text-red-300"
                >
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-600 dark:text-red-400" />
                  <span>{chatError}</span>
                </div>
              )}
              <div ref={streamEndRef} />
            </div>

            {/* Footer Input */}
            <form
              onSubmit={handleSubmit}
              className="border-t border-[#e3e7ed] dark:border-[#1e2430] bg-[#f5f6f8] dark:bg-[#0a0c10] p-3 flex items-center gap-2"
            >
              <input
                ref={inputRef}
                type="text"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder="Ask about an error, line, or cause..."
                className="flex-1 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-3 py-2 text-xs text-neutral-900 dark:text-[#e6eaf2] placeholder:text-neutral-400 dark:placeholder:text-[#7a869e] focus:border-blue-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={!input.trim() || sending}
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 disabled:opacity-45 whitespace-nowrap shrink-0"
              >
                <Send className="h-3.5 w-3.5" />
                Send
              </button>
            </form>
          </>
        )}
      </aside>
    </div>
  );
}
