import { Fragment, type ReactNode } from 'react';
import type { InvestigationStatus, LogLevel } from '../../types/logsense';

/**
 * Single source of truth for severity colors, typography, and chart hex values.
 * Every status pairs color with an explicit text label for color-blind clarity.
 */
export const SEVERITY_META: Record<
  LogLevel,
  {
    label: string;
    shortLabel: string;
    textClass: string;
    barClass: string;
    borderClass: string;
    hex: string;
    priority: number;
  }
> = {
  FATAL: {
    label: 'Fatal',
    shortLabel: 'FATAL',
    textClass: 'text-rose-600 dark:text-rose-400',
    barClass: 'bg-rose-500',
    borderClass: 'border-rose-500/45',
    hex: '#f43f5e',
    priority: 6,
  },
  CRITICAL: {
    label: 'Critical',
    shortLabel: 'CRIT',
    textClass: 'text-red-600 dark:text-red-400',
    barClass: 'bg-red-500',
    borderClass: 'border-red-500/45',
    hex: '#ef4444',
    priority: 5,
  },
  ERROR: {
    label: 'Error',
    shortLabel: 'ERROR',
    textClass: 'text-orange-600 dark:text-orange-400',
    barClass: 'bg-orange-500',
    borderClass: 'border-orange-500/45',
    hex: '#f97316',
    priority: 4,
  },
  WARNING: {
    label: 'Warning',
    shortLabel: 'WARN',
    textClass: 'text-amber-600 dark:text-amber-400',
    barClass: 'bg-amber-500',
    borderClass: 'border-amber-500/45',
    hex: '#f59e0b',
    priority: 3,
  },
  INFO: {
    label: 'Info',
    shortLabel: 'INFO',
    textClass: 'text-emerald-600 dark:text-emerald-400',
    barClass: 'bg-emerald-500',
    borderClass: 'border-emerald-500/35',
    hex: '#10b981',
    priority: 2,
  },
  DEBUG: {
    label: 'Debug',
    shortLabel: 'DEBUG',
    textClass: 'text-sky-600 dark:text-sky-400',
    barClass: 'bg-sky-500',
    borderClass: 'border-sky-500/35',
    hex: '#38bdf8',
    priority: 1,
  },
  UNKNOWN: {
    label: 'Unknown',
    shortLabel: 'UNK',
    textClass: 'text-neutral-500 dark:text-neutral-400',
    barClass: 'bg-neutral-500',
    borderClass: 'border-neutral-500/35',
    hex: '#6b7280',
    priority: 0,
  },
};

export const STATUS_META: Record<
  InvestigationStatus,
  { label: string; textClass: string }
> = {
  open: {
    label: 'Open',
    textClass: 'text-amber-600 dark:text-amber-400',
  },
  investigating: {
    label: 'Investigating',
    textClass: 'text-blue-600 dark:text-blue-400',
  },
  resolved: {
    label: 'Resolved',
    textClass: 'text-emerald-600 dark:text-emerald-400',
  },
};

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 pb-1">
      <div className="min-w-0 space-y-1">
        <h1 className="font-display text-xl font-semibold tracking-tight text-neutral-900 dark:text-white">
          {title}
        </h1>
        {description && (
          <p className="text-xs leading-relaxed text-neutral-600 dark:text-[#94a0b8] max-w-3xl">
            {description}
          </p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}

export function SectionCard({
  title,
  subtitle,
  action,
  className = '',
  noPadding = false,
  children,
}: {
  title?: string;
  subtitle?: string;
  action?: ReactNode;
  className?: string;
  noPadding?: boolean;
  children: ReactNode;
}) {
  return (
    <section
      className={`rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] ${className}`}
    >
      {(title || action) && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#e3e7ed] dark:border-[#1e2430] px-5 py-3.5">
          <div className="min-w-0">
            {title && (
              <h2 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
                {title}
              </h2>
            )}
            {subtitle && (
              <p className="mt-0.5 text-xs text-neutral-500 dark:text-[#8693ab]">
                {subtitle}
              </p>
            )}
          </div>
          {action && <div className="shrink-0">{action}</div>}
        </div>
      )}
      <div className={noPadding ? '' : 'p-5'}>{children}</div>
    </section>
  );
}

export function MetricCard({
  label,
  value,
  meta,
  toneClass = 'text-neutral-900 dark:text-white',
  hoverBorderClass = 'hover:border-blue-500/70',
  onClick,
}: {
  label: string;
  value: string;
  meta: string;
  toneClass?: string;
  hoverBorderClass?: string;
  onClick?: () => void;
}) {
  const baseClass =
    'group w-full rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] px-4 py-3.5 text-left transition-colors duration-150';

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        className={`${baseClass} ${hoverBorderClass} hover:bg-[#fafbfc] dark:hover:bg-[#141821]`}
      >
        <p className="text-xs font-medium text-neutral-500 dark:text-[#8693ab]">{label}</p>
        <p className={`mt-1.5 font-mono text-2xl font-semibold tabular-nums tracking-tight ${toneClass}`}>
          {value}
        </p>
        <p className="mt-1.5 text-[11px] font-mono tabular-nums text-neutral-500 dark:text-[#7a869e] group-hover:text-blue-600 dark:group-hover:text-blue-400 transition-colors">
          {meta}
        </p>
      </button>
    );
  }

  return (
    <div className={baseClass}>
      <p className="text-xs font-medium text-neutral-500 dark:text-[#8693ab]">{label}</p>
      <p className={`mt-1.5 font-mono text-2xl font-semibold tabular-nums tracking-tight ${toneClass}`}>
        {value}
      </p>
      <p className="mt-1.5 text-[11px] font-mono tabular-nums text-neutral-500 dark:text-[#7a869e]">
        {meta}
      </p>
    </div>
  );
}

export function StatusToggle({
  value,
  onChange,
}: {
  value: InvestigationStatus;
  onChange: (next: InvestigationStatus) => void;
}) {
  return (
    <div
      role="group"
      aria-label="Investigation status"
      className="inline-flex items-center gap-0.5 rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f1f3f6] dark:bg-[#0a0c10] p-0.5"
    >
      {(['open', 'investigating', 'resolved'] as InvestigationStatus[]).map((status) => {
        const active = value === status;
        return (
          <button
            key={status}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(status)}
            className={`rounded px-2.5 py-1 text-xs font-medium capitalize transition-colors duration-150 whitespace-nowrap shrink-0 ${
              active
                ? 'bg-white dark:bg-[#1c212c] text-neutral-900 dark:text-white shadow-xs'
                : 'text-neutral-600 dark:text-[#8693ab] hover:text-neutral-900 dark:hover:text-neutral-100'
            }`}
          >
            {status}
          </button>
        );
      })}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  actionLabel,
  onAction,
  secondaryActionLabel,
  onSecondaryAction,
}: {
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
  secondaryActionLabel?: string;
  onSecondaryAction?: () => void;
}) {
  return (
    <div className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] px-6 py-12 text-center space-y-3">
      <h2 className="font-display text-base font-semibold text-neutral-900 dark:text-white">
        {title}
      </h2>
      <p className="mx-auto max-w-md text-xs leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
        {description}
      </p>
      {(actionLabel || secondaryActionLabel) && (
        <div className="flex flex-wrap items-center justify-center gap-2.5 pt-2">
          {actionLabel && onAction && (
            <button
              type="button"
              onClick={onAction}
              className="rounded-md bg-blue-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
            >
              {actionLabel}
            </button>
          )}
          {secondaryActionLabel && onSecondaryAction && (
            <button
              type="button"
              onClick={onSecondaryAction}
              className="rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-4 py-2 text-xs font-medium text-neutral-800 dark:text-neutral-200 transition-colors hover:border-blue-500 whitespace-nowrap shrink-0"
            >
              {secondaryActionLabel}
            </button>
          )}
        </div>
      )}
    </div>
  );
}

/**
 * Safely formats basic inline markdown (**bold**, `code`, bullet lists, headings)
 * into React nodes with zero raw HTML injection.
 */
function renderInlineTokens(line: string, keyPrefix: string): ReactNode[] {
  const tokens = line.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return tokens.map((tok, idx) => {
    if (tok.startsWith('**') && tok.endsWith('**') && tok.length > 4) {
      return (
        <strong
          key={`${keyPrefix}-${idx}`}
          className="font-semibold text-neutral-900 dark:text-white"
        >
          {tok.slice(2, -2)}
        </strong>
      );
    }
    if (tok.startsWith('`') && tok.endsWith('`') && tok.length > 2) {
      return (
        <code
          key={`${keyPrefix}-${idx}`}
          className="rounded bg-neutral-200/80 dark:bg-[#1c212c] px-1 py-0.5 font-mono text-[11px] text-neutral-900 dark:text-[#e6eaf2]"
        >
          {tok.slice(1, -1)}
        </code>
      );
    }
    return <Fragment key={`${keyPrefix}-${idx}`}>{tok}</Fragment>;
  });
}

export function FormattedMarkdown({ content }: { content: string }) {
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const blocks: ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Fenced code block
    if (line.trim().startsWith('```')) {
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i++;
      }
      i++;
      blocks.push(
        <pre
          key={`code-${i}`}
          className="my-2 overflow-x-auto rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] p-2.5 font-mono text-[11px] leading-relaxed text-neutral-800 dark:text-[#e6eaf2]"
        >
          {codeLines.join('\n')}
        </pre>
      );
      continue;
    }

    // Blank line spacer
    if (!line.trim()) {
      i++;
      continue;
    }

    // Heading
    const headingMatch = line.match(/^(#{1,3})\s+(.+)$/);
    if (headingMatch) {
      blocks.push(
        <p
          key={`h-${i}`}
          className="mt-2.5 first:mt-0 font-display text-xs font-semibold text-neutral-900 dark:text-white"
        >
          {renderInlineTokens(headingMatch[2], `ht-${i}`)}
        </p>
      );
      i++;
      continue;
    }

    // Bullet list
    if (/^\s*[-*•]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*•]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*•]\s+/, ''));
        i++;
      }
      blocks.push(
        <ul key={`ul-${i}`} className="my-1.5 space-y-1 pl-4 list-disc">
          {items.map((item, idx) => (
            <li key={idx} className="leading-relaxed">
              {renderInlineTokens(item, `li-${i}-${idx}`)}
            </li>
          ))}
        </ul>
      );
      continue;
    }

    // Numbered list
    if (/^\s*\d+[.)]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+[.)]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+[.)]\s+/, ''));
        i++;
      }
      blocks.push(
        <ol key={`ol-${i}`} className="my-1.5 space-y-1 pl-4 list-decimal">
          {items.map((item, idx) => (
            <li key={idx} className="leading-relaxed">
              {renderInlineTokens(item, `oli-${i}-${idx}`)}
            </li>
          ))}
        </ol>
      );
      continue;
    }

    // Regular paragraph
    blocks.push(
      <p key={`p-${i}`} className="my-1.5 first:mt-0 last:mb-0 leading-relaxed break-words">
        {renderInlineTokens(line, `pt-${i}`)}
      </p>
    );
    i++;
  }

  return <div className="space-y-0.5">{blocks}</div>;
}
