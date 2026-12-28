import PDFDocument from 'pdfkit';
import type { InvestigationRecord } from '../../src/types/logsense.ts';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function stripPdfControlChars(text: string): string {
  return text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
}

/**
 * Streams a structured multi-section PDF investigation report using PDFKit.
 */
export function buildInvestigationPdfBuffer(
  record: InvestigationRecord
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const safeTitle = stripPdfControlChars(record.fileName).slice(0, 140);
    const doc = new PDFDocument({
      size: 'A4',
      margin: 48,
      info: {
        Title: `LogSense AI Investigation Report - ${safeTitle}`,
        Author: 'LogSense AI',
        Subject: 'Application Log Analysis & Root Cause Report',
      },
    });

    const chunks: Buffer[] = [];
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const report = record.rootCauseReport;
    const summary = record.summary;

    const addSectionHeading = (title: string) => {
      doc.moveDown(0.8);
      doc
        .font('Helvetica-Bold')
        .fontSize(13)
        .fillColor('#1E3A8A')
        .text(title);
      doc
        .moveTo(doc.page.margins.left, doc.y + 2)
        .lineTo(doc.page.width - doc.page.margins.right, doc.y + 2)
        .strokeColor('#CBD5E1')
        .lineWidth(0.75)
        .stroke();
      doc.moveDown(0.45);
      doc.font('Helvetica').fontSize(10).fillColor('#1E293B');
    };

    // Report Title Banner
    doc
      .font('Helvetica-Bold')
      .fontSize(20)
      .fillColor('#0F172A')
      .text('LogSense AI — Root Cause Investigation Report');
    doc
      .font('Helvetica')
      .fontSize(10)
      .fillColor('#475569')
      .text("Don't just detect errors. Understand why they happen.");

    doc.moveDown(0.6);

    // 1. Project & File Metadata
    addSectionHeading('1. Investigation & File Metadata');
    doc.text(`File Name: ${record.fileName}`);
    doc.text(
      `Format & Size: ${summary.formatDetection?.label ?? record.fileFormat.toUpperCase()} · ${formatBytes(record.fileSizeBytes)}`
    );
    doc.text(`Investigation ID: ${record.id}`);
    doc.text(`Analyzed At: ${new Date(record.createdAt).toUTCString()}`);
    doc.text(
      `Log Time Window: ${summary.timeRange.start ?? 'N/A'} to ${summary.timeRange.end ?? 'N/A'} (${summary.timeRange.durationLabel})`
    );
    doc.text(
      `Analysis Engine: ${report.mode === 'gemini' ? `Google Gemini (${report.modelName})` : 'Local Rule-Based Analysis Mode'}`
    );
    if (record.redaction.redactionCount > 0) {
      doc.text(
        `Security Redaction: ${record.redaction.redactionCount} credential/secret pattern(s) scrubbed before AI inspection (${record.redaction.redactionTypes.join(', ')}).`
      );
    }

    // 2. Log Summary & Error Statistics
    addSectionHeading('2. Log Summary & Severity Statistics');
    doc.text(`Total Parsed Entries: ${summary.totalEntries} (Raw lines: ${summary.totalRawLines})`);
    doc.text(`Overall Error Rate: ${summary.errorRatePercent}%`);
    doc.text(
      `Severity Breakdown — FATAL: ${summary.severityCounts.FATAL} | CRITICAL: ${summary.severityCounts.CRITICAL} | ERROR: ${summary.severityCounts.ERROR} | WARNING: ${summary.severityCounts.WARNING} | INFO: ${summary.severityCounts.INFO} | DEBUG: ${summary.severityCounts.DEBUG} | UNKNOWN: ${summary.severityCounts.UNKNOWN}`
    );
    if (summary.duplicateSummary) {
      doc.text(
        `Deduplication — Exact duplicate events: ${summary.duplicateSummary.exactDuplicateEvents} across ${summary.duplicateSummary.exactDuplicateGroupCount} group(s) | Recurring pattern templates: ${summary.duplicateSummary.recurringPatternCount}`
      );
    }
    if (summary.isTruncated && summary.truncatedLineCount) {
      doc.text(
        `Notice: Input exceeded the line cap; ${summary.truncatedLineCount.toLocaleString()} trailing line(s) were not parsed.`
      );
    }
    if (summary.malformedLineCount > 0) {
      doc.text(
        `Parse Warnings: ${summary.malformedLineCount} malformed/unstructured line(s) preserved verbatim for inspection.`
      );
    }
    if (summary.firstFailure) {
      doc.moveDown(0.3);
      doc
        .font('Helvetica-Bold')
        .text(`First Recorded Failure (Line ${summary.firstFailure.lineNumber} · ${summary.firstFailure.level}):`);
      doc.font('Helvetica').text(summary.firstFailure.message);
    }

    // 3. Identified Patterns & Frequency Anomalies
    addSectionHeading('3. Identified Error Patterns & Anomalies');
    if (record.errorClusters.length === 0) {
      doc.text('No recurring error or warning clusters detected.');
    } else {
      record.errorClusters.slice(0, 6).forEach((c, idx) => {
        doc
          .font('Helvetica-Bold')
          .text(`${idx + 1}. [${c.level}] ${c.count} occurrences (${c.percentage}%) · ${c.similarityGroup}`);
        doc
          .font('Helvetica')
          .fillColor('#334155')
          .text(`   Sample: ${c.sampleMessage.slice(0, 180)}`)
          .fillColor('#1E293B');
      });
    }

    const spikes = record.anomalies.filter((a) => a.isAnomaly);
    if (spikes.length > 0) {
      doc.moveDown(0.4);
      doc.font('Helvetica-Bold').text('Abnormal Frequency Spikes:');
      doc.font('Helvetica');
      spikes.slice(0, 4).forEach((s) => {
        doc.text(
          `• ${s.bucketLabel}: ${s.errorCount + s.criticalCount} failures (baseline avg ${s.baselineAvg}, z-score ${s.zScore})`
        );
      });
    }

    // 4. Root Cause Analysis
    addSectionHeading('4. Root Cause Analysis');
    doc.font('Helvetica-Bold').text('Executive Summary:');
    doc.font('Helvetica').text(report.executiveSummary);
    doc.moveDown(0.3);

    doc.font('Helvetica-Bold').text('Trigger Event:');
    doc.font('Helvetica').text(report.triggerEvent);
    doc.moveDown(0.3);

    doc.font('Helvetica-Bold').text('Probable Root Cause:');
    doc.font('Helvetica').text(report.probableRootCause);
    doc.moveDown(0.3);

    doc
      .font('Helvetica-Bold')
      .text(
        `Diagnosis Status: ${(report.diagnosisStatus ?? 'probable').toUpperCase()} | Confidence: ${report.confidence.level} (${report.confidence.score}%)`
      );
    doc.font('Helvetica').text(report.confidence.rationale);
    if (report.uncertaintyNote) {
      doc.moveDown(0.2);
      doc
        .font('Helvetica-Oblique')
        .fillColor('#92400E')
        .text(`Uncertainty Note: ${report.uncertaintyNote}`)
        .fillColor('#1E293B')
        .font('Helvetica');
    }

    if (report.potentialImpact) {
      doc.moveDown(0.4);
      doc
        .font('Helvetica-Bold')
        .text(`Potential Impact (${report.potentialImpact.severity}):`);
      doc.font('Helvetica').text(report.potentialImpact.summary);
      report.potentialImpact.userFacingEffects.forEach((effect) =>
        doc.text(`• ${effect}`)
      );
      doc
        .font('Helvetica-Oblique')
        .fontSize(9)
        .fillColor('#475569')
        .text(report.potentialImpact.observedVsInferred)
        .font('Helvetica')
        .fontSize(10)
        .fillColor('#1E293B');
    }

    doc.moveDown(0.4);
    doc.font('Helvetica-Bold').text('Confirmed Observations (Direct Log Facts):');
    doc.font('Helvetica');
    report.confirmedObservations.forEach((obs) => doc.text(`• ${obs}`));

    doc.moveDown(0.4);
    doc.font('Helvetica-Bold').text('Reasoned Hypotheses:');
    doc.font('Helvetica');
    report.hypotheses.forEach((hyp) => doc.text(`• ${hyp}`));

    if (report.relatedErrors.length > 0) {
      doc.moveDown(0.4);
      doc.font('Helvetica-Bold').text('Related Error Patterns:');
      doc.font('Helvetica');
      report.relatedErrors.forEach((re) => doc.text(`• ${re}`));
    }

    if (report.alternativeCauses.length > 0) {
      doc.moveDown(0.4);
      doc.font('Helvetica-Bold').text('Alternative Possible Causes:');
      doc.font('Helvetica');
      report.alternativeCauses.forEach((alt) => doc.text(`• ${alt}`));
    }

    // 5. Supporting Log Evidence
    addSectionHeading('5. Supporting Log Evidence (Verified)');
    if (report.supportingEvidence.length === 0) {
      doc.text('No specific log lines verified.');
    } else {
      report.supportingEvidence.forEach((ev) => {
        doc
          .font('Courier-Bold')
          .fontSize(9)
          .fillColor('#0F172A')
          .text(
            `L${ev.lineNumber} [${ev.level}]${ev.service ? ` (${ev.service})` : ''} ${ev.timestamp}`
          );
        doc
          .font('Courier')
          .fontSize(8.5)
          .fillColor('#334155')
          .text(`  ${ev.excerpt}`);
        doc
          .font('Helvetica')
          .fontSize(9.5)
          .fillColor('#475569')
          .text(`  Relevance: ${ev.relevance}`);
        doc.moveDown(0.25);
      });
      doc.font('Helvetica').fontSize(10).fillColor('#1E293B');
    }

    if (report.chronologicalSequence && report.chronologicalSequence.length > 0) {
      addSectionHeading('6. Chronological Sequence & Causal Links');
      report.chronologicalSequence.forEach((step, idx) => {
        doc
          .font('Helvetica-Bold')
          .text(
            `${idx + 1}. L${step.lineNumber} [${step.level}] ${step.service} @ ${step.timestamp} (${step.relationshipType})`
          );
        doc.font('Courier').fontSize(8.5).text(`   ${step.event}`);
        doc
          .font('Helvetica')
          .fontSize(9.5)
          .fillColor('#475569')
          .text(`   Causal link: ${step.causalLink}`)
          .fillColor('#1E293B')
          .fontSize(10);
        doc.moveDown(0.2);
      });
    }

    // 7. AI Recommendations & Prevention
    addSectionHeading('7. Debugging Steps, Remediation & Prevention');
    if (report.debuggingSteps && report.debuggingSteps.length > 0) {
      doc.font('Helvetica-Bold').text('Prioritized Debugging Steps:');
      doc.font('Helvetica');
      report.debuggingSteps.forEach((step, i) => doc.text(`${i + 1}. ${step}`));
      doc.moveDown(0.4);
    }

    report.recommendations.forEach((rec, idx) => {
      doc.font('Helvetica-Bold').text(`${idx + 1}. ${rec.title}`);
      doc.font('Helvetica').text(rec.explanation);
      if (rec.debuggingSteps.length > 0) {
        doc.font('Helvetica-Bold').text('   Debugging Steps:');
        doc.font('Helvetica');
        rec.debuggingSteps.forEach((step) => doc.text(`   - ${step}`));
      }
      if (rec.possibleSolutions.length > 0) {
        doc.font('Helvetica-Bold').text('   Suggested Remediation:');
        doc.font('Helvetica');
        rec.possibleSolutions.forEach((sol) => doc.text(`   - ${sol}`));
      }
      if (rec.preventionSteps.length > 0) {
        doc.font('Helvetica-Bold').text('   Prevention Recommendations:');
        doc.font('Helvetica');
        rec.preventionSteps.forEach((prev) => doc.text(`   - ${prev}`));
      }
      doc.moveDown(0.4);
    });

    if (report.missingInformation && report.missingInformation.length > 0) {
      addSectionHeading('8. Missing Information Required to Confirm Diagnosis');
      report.missingInformation.forEach((gap) => doc.text(`• ${gap}`));
    }

    // 9. Incident Causality Sequence & Conclusion
    if (record.causalityGraph && record.causalityGraph.nodes.length > 0) {
      addSectionHeading('9. Incident Causality Map Stages');
      record.causalityGraph.nodes.forEach((node, idx) => {
        doc
          .font('Helvetica-Bold')
          .text(
            `${idx + 1}. [${node.level}] ${node.service} (Lines: ${node.lineNumbers.join(', ')})`
          );
        doc.font('Helvetica').text(`   ${node.evidenceExcerpt}`);
      });
      doc.moveDown(0.3);
      doc
        .font('Helvetica-Oblique')
        .fontSize(9)
        .fillColor('#475569')
        .text(record.causalityGraph.disclaimer);
      doc.font('Helvetica').fontSize(10).fillColor('#1E293B');
    }

    // 9b. Reconstructed Incident Timeline
    if (record.reconstructedTimeline && record.reconstructedTimeline.events.length > 0) {
      const tl = record.reconstructedTimeline;
      addSectionHeading('9b. Reconstructed Incident Timeline');
      doc.text(
        `Timestamp coverage: ${tl.timestampStats.coveragePercent}% (${tl.timestampStats.normalizedCount}/${tl.timestampStats.totalEntries} normalized) · Span: ${tl.timestampStats.spanLabel} · Out-of-order: ${tl.timestampStats.outOfOrderCount}`
      );
      if (tl.earliestWarning) {
        doc.text(
          `Earliest Warning: L${tl.earliestWarning.lineNumber} (${tl.earliestWarning.service}) @ ${tl.earliestWarning.timestampUtc ?? 'no timestamp'} — ${tl.earliestWarning.message}`
        );
      }
      if (tl.earliestFailure) {
        doc.text(
          `Earliest Failure: L${tl.earliestFailure.lineNumber} [${tl.earliestFailure.level}] (${tl.earliestFailure.service}) @ ${tl.earliestFailure.timestampUtc ?? 'no timestamp'} — ${tl.earliestFailure.message}`
        );
      }
      if (tl.cascades.length > 0) {
        doc.moveDown(0.25);
        doc.font('Helvetica-Bold').text('Potential Cascading Failures:');
        doc.font('Helvetica');
        tl.cascades.slice(0, 3).forEach((c) => {
          doc.text(`• ${c.title} (${c.evidenceStrength}): ${c.explanation}`);
        });
      }
      doc.moveDown(0.25);
      tl.events.slice(0, 12).forEach((ev) => {
        const ref =
          ev.entryCount > 1
            ? `L${ev.firstLineNumber}-L${ev.lastLineNumber} (x${ev.entryCount})`
            : `L${ev.firstLineNumber}`;
        doc.text(
          `• ${ev.timestampUtc ?? 'NO_TIMESTAMP'} | ${ref} | ${ev.level} (${ev.service}) — ${ev.title}`
        );
      });
      doc.moveDown(0.25);
      doc
        .font('Helvetica-Oblique')
        .fontSize(9)
        .fillColor('#475569')
        .text(tl.disclaimer);
      doc.font('Helvetica').fontSize(10).fillColor('#1E293B');
    }

    addSectionHeading('10. Investigation Conclusion');
    doc.text(
      `Status: ${record.status.toUpperCase()} | Diagnosis: ${(report.diagnosisStatus ?? 'probable').toUpperCase()} | Confidence: ${report.confidence.level} (${report.confidence.score}%)`
    );
    doc.moveDown(0.25);
    doc.text(report.probableRootCause);

    doc.end();
  });
}
