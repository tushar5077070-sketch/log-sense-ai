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
    `Status: ${status} | Diagnosis: ${(rca.diagnosisStatus ?? 'probable').toUpperCase()} | Confidence: ${rca.confidence.score}% (${rca.confidence.level})`,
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

  if (rca.uncertaintyNote) {
    lines.push('', `> Uncertainty note: ${rca.uncertaintyNote}`);
  }

  if (rca.potentialImpact) {
    lines.push(
      '',
      `## Potential Impact (${rca.potentialImpact.severity})`,
      rca.potentialImpact.summary,
      rca.potentialImpact.observedVsInferred
    );
  }

  if (rca.supportingEvidence.length > 0) {
    lines.push('', '## Key Evidence (Verified)');
    for (const ev of rca.supportingEvidence.slice(0, 6)) {
      lines.push(
        `- L${ev.lineNumber} [${ev.level}]${ev.service ? ` (${ev.service})` : ''} ${ev.timestamp}: ${ev.excerpt}`
      );
    }
  }

  if (rca.chronologicalSequence && rca.chronologicalSequence.length > 0) {
    lines.push('', '## Chronological Sequence');
    for (const step of rca.chronologicalSequence.slice(0, 6)) {
      lines.push(
        `- L${step.lineNumber} [${step.relationshipType}] (${step.service}): ${step.event} — ${step.causalLink}`
      );
    }
  }

  if (rca.alternativeCauses.length > 0) {
    lines.push('', '## Alternative Possible Causes');
    for (const alt of rca.alternativeCauses.slice(0, 4)) {
      lines.push(`- ${alt}`);
    }
  }

  if (rca.debuggingSteps && rca.debuggingSteps.length > 0) {
    lines.push('', '## Recommended Debugging Steps');
    for (const step of rca.debuggingSteps.slice(0, 6)) {
      lines.push(`- ${step}`);
    }
  }

  if (rca.recommendations.length > 0) {
    lines.push('', '## Suggested Remediation');
    for (const rec of rca.recommendations.slice(0, 3)) {
      lines.push(`- **${rec.title}**: ${rec.explanation}`);
    }
  }

  if (rca.missingInformation && rca.missingInformation.length > 0) {
    lines.push('', '## Missing Information Needed to Confirm');
    for (const gap of rca.missingInformation.slice(0, 6)) {
      lines.push(`- ${gap}`);
    }
  }

  return lines.join('\n');
}
