import { useEffect } from 'react';
import { Keyboard, X } from 'lucide-react';

interface ShortcutsModalProps {
  open: boolean;
  onClose: () => void;
}

const SHORTCUT_GROUPS: Array<{
  title: string;
  items: Array<{ keys: string[]; description: string }>;
}> = [
  {
    title: 'Workspace',
    items: [
      { keys: ['Ctrl / ⌘', 'J'], description: 'Toggle AI Assistant drawer' },
      { keys: ['/'], description: 'Focus active view search input' },
      { keys: ['?'], description: 'Show or hide keyboard shortcuts' },
      { keys: ['Esc'], description: 'Close active drawer, modal, or context panel' },
    ],
  },
  {
    title: 'Incident Timeline',
    items: [
      { keys: ['↑', '↓'], description: 'Move between visible timeline events' },
      { keys: ['Enter'], description: 'Inspect selected event context panel' },
    ],
  },
  {
    title: 'Log Explorer',
    items: [
      { keys: ['Tab'], description: 'Move across filters, sort headers, and rows' },
      { keys: ['Enter'], description: 'Expand or collapse focused log entry' },
    ],
  },
];

export function ShortcutsModal({ open, onClose }: ShortcutsModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown, true);
    return () => window.removeEventListener('keydown', onKeyDown, true);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Keyboard shortcuts"
    >
      <button
        type="button"
        aria-label="Close keyboard shortcuts"
        onClick={onClose}
        className="fixed inset-0 bg-black/55 backdrop-blur-[1px]"
      />

      <div className="animate-panel-expand relative z-10 w-full max-w-md rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] shadow-2xl shadow-black/30 overflow-hidden">
        <div className="flex items-center justify-between border-b border-[#e3e7ed] dark:border-[#1e2430] px-5 py-3.5">
          <div className="flex items-center gap-2">
            <Keyboard className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            <h2 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
              Keyboard shortcuts
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close keyboard shortcuts"
            className="rounded-md p-1 text-neutral-500 dark:text-[#8693ab] transition-colors hover:bg-neutral-100 dark:hover:bg-[#1c212c] hover:text-neutral-900 dark:hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430] px-5 py-2">
          {SHORTCUT_GROUPS.map((group) => (
            <div key={group.title} className="py-3.5 space-y-2.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-neutral-500 dark:text-[#7a869e]">
                {group.title}
              </p>
              <ul className="space-y-2">
                {group.items.map((item) => (
                  <li
                    key={item.description}
                    className="flex items-center justify-between gap-4 text-xs"
                  >
                    <span className="text-neutral-700 dark:text-[#c7d0e0]">
                      {item.description}
                    </span>
                    <span className="flex items-center gap-1 shrink-0">
                      {item.keys.map((key) => (
                        <kbd
                          key={key}
                          className="rounded border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f5f6f8] dark:bg-[#0a0c10] px-1.5 py-0.5 font-mono text-[10px] font-medium text-neutral-800 dark:text-[#e6eaf2]"
                        >
                          {key}
                        </kbd>
                      ))}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>

        <div className="flex items-center justify-between border-t border-[#e3e7ed] dark:border-[#1e2430] bg-[#f9fafb] dark:bg-[#0a0c10] px-5 py-2.5 text-[11px] text-neutral-500 dark:text-[#8693ab]">
          <span>Shortcuts pause while typing in inputs.</span>
          <button
            type="button"
            onClick={onClose}
            className="font-medium text-blue-600 dark:text-blue-400 hover:underline"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
