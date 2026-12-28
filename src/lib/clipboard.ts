import type { InvestigationRecord } from '../types/logsense';

/**
 * Copies text to the clipboard using the async Clipboard API with a textarea
 * fallback for restricted iframe or HTTP contexts.
 */
export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (!text) return false;

  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback
    }
  }

  if (typeof document === 'undefined') return false;

  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.top = '-9999px';
  textarea.style.left = '-9999px';
  document.body.appendChild(textarea);
  textarea.select();

  try {
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    document.body.removeChild(textarea);
  }
}

/**
 * Formats an investigation record's root cause findings as concise Markdown
 * suitable for pasting into Slack, Linear, Jira, or GitHub issues.
 */
export function formatInvestigationSummary(investigation: InvestigationRecord): string {
  const { summary, rootCauseReport: rca, fileName, status } = investigation;
  const criticalCount = summary.severityCounts.CRITICAL + summary.severityCounts.FATAL;
  const lines: string[] = [
    `# LogSense AI Investigation: ${fileName}`,
    `Status: ${status} | Confidence: ${rca.confidence.score}% (${rca.confidence.level})`,
    `Entries: ${summary.totalEntries.toLocaleString()} | Critical/Fatal: ${criticalCount} | Errors: ${summary.severityCounts.ERROR} | Warnings: ${summary.severityCounts.WARNING} | Error Rate: ${summary.errorRatePercent}%`,
    `Duration: ${summary.timeRange.durationLabel}`,
    '',
    '## Probable Root Cause',
    rca.probableRootCause,
    '',
    rca.executiveSummary,
    '',
    `Trigger: ${rca.triggerEvent}`,
  ];

  if (rca.supportingEvidence.length > 0) {
    lines.push('', '## Key Evidence');
    for (const ev of rca.supportingEvidence.slice(0, 5)) {
      lines.push(`- Line ${ev.lineNumber} [${ev.level}] ${ev.excerpt}`);
    }
  }

  if (rca.recommendations.length > 0) {
    lines.push('', '## Top Recommendations');
    for (const rec of rca.recommendations.slice(0, 3)) {
      lines.push(`- **${rec.title}**: ${rec.explanation}`);
    }
  }

  return lines.join('\n');
}
