import { useEffect, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { copyTextToClipboard } from '../../lib/clipboard';

interface CopyButtonProps {
  text: string | (() => string);
  label?: string;
  copiedLabel?: string;
  title?: string;
  ariaLabel?: string;
  successMessage?: string;
  className?: string;
  iconOnly?: boolean;
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

export function CopyButton({
  text,
  label = 'Copy',
  copiedLabel = 'Copied',
  title,
  ariaLabel,
  successMessage,
  className = '',
  iconOnly = false,
  onNotify,
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1800);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const handleCopy = async () => {
    const value = typeof text === 'function' ? text() : text;
    const ok = await copyTextToClipboard(value);
    if (ok) {
      setCopied(true);
      if (successMessage) {
        onNotify?.('success', successMessage);
      }
    } else {
      onNotify?.(
        'error',
        'Copy failed',
        'Clipboard access was blocked by your browser. Select and copy manually.'
      );
    }
  };

  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        void handleCopy();
      }}
      title={title ?? (copied ? copiedLabel : label)}
      aria-label={ariaLabel ?? (copied ? copiedLabel : label)}
      className={
        className ||
        `inline-flex items-center gap-1 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] ${
          iconOnly ? 'p-1' : 'px-2 py-1'
        } text-[11px] font-medium text-neutral-700 dark:text-[#c7d0e0] transition-colors duration-150 hover:border-blue-500 hover:text-neutral-900 dark:hover:text-white whitespace-nowrap shrink-0`
      }
    >
      {copied ? (
        <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
      ) : (
        <Copy className="h-3.5 w-3.5 shrink-0" />
      )}
      {!iconOnly && <span>{copied ? copiedLabel : label}</span>}
    </button>
  );
}
