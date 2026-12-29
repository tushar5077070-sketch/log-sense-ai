import crypto from 'node:crypto';
import type { InvestigationRecord } from '../../../src/types/logsense.ts';
import { redactText } from '../secretRedactor.ts';
import { safeIntegrationFetch } from './safeFetch.ts';
import type { AdapterTestResult } from './types.ts';

const REPO_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;

export function validateGithubRepo(rawRepo: string): { owner: string; repo: string; full: string } {
  const cleaned = rawRepo.trim().replace(/^https?:\/\/github\.com\//i, '').replace(/\.git$/i, '').replace(/\/+$/, '');
  if (!REPO_RE.test(cleaned)) {
    throw new Error('Repository must be in "owner/repo" format (e.g., octocat/payments-api).');
  }
  const [owner, repo] = cleaned.split('/');
  return { owner, repo, full: `${owner}/${repo}` };
}

function githubHeaders(token: string): Record<string, string> {
  return {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'LogSense-AI',
    'Content-Type': 'application/json',
  };
}

function safeGithubError(status: number, fallback: string): string {
  if (status === 401) return 'GitHub rejected the token (401 Unauthorized). Check that your PAT is valid and not expired.';
  if (status === 403) return 'GitHub denied access (403 Forbidden). Ensure the token has repository access and required scopes (actions:read / issues:write), or check rate limits.';
  if (status === 404) return 'GitHub repository or resource not found (404). Verify owner/repo and token visibility.';
  if (status === 422) return 'GitHub rejected the request payload (422 Unprocessable Entity).';
  return fallback;
}

export async function testGithubConnection(params: {
  token: string;
  repo: string;
}): Promise<AdapterTestResult> {
  const { owner, repo, full } = validateGithubRepo(params.repo);
  if (!params.token.trim()) {
    return { ok: false, message: 'No GitHub token provided. Enter a Personal Access Token if you want to connect this repository.' };
  }

  const userRes = await safeIntegrationFetch('https://api.github.com/user', 'github', {
    method: 'GET',
    headers: githubHeaders(params.token),
  });
  if (!userRes.ok) {
    return { ok: false, message: safeGithubError(userRes.status, `GitHub authentication failed (${userRes.status}).`) };
  }
  const userJson = (await userRes.json()) as { login?: string };

  const repoRes = await safeIntegrationFetch(
    `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
    'github',
    {
      method: 'GET',
      headers: githubHeaders(params.token),
    }
  );
  if (!repoRes.ok) {
    return { ok: false, message: safeGithubError(repoRes.status, `Could not access ${full} (${repoRes.status}).`) };
  }
  const repoJson = (await repoRes.json()) as { full_name?: string; private?: boolean; permissions?: Record<string, boolean> };
  const scopesHeader = userRes.headers.get('x-oauth-scopes') || 'fine-grained';

  return {
    ok: true,
    message: `Connected to ${repoJson.full_name ?? full} as @${userJson.login ?? 'unknown'}.`,
    details: {
      account: userJson.login ?? 'unknown',
      repo: repoJson.full_name ?? full,
      visibility: repoJson.private ? 'private' : 'public',
      scopes: scopesHeader,
    },
  };
}

export interface GithubSyncPayload {
  externalId: string;
  sourceName: string;
  contentHash: string;
  logText: string;
  runCount: number;
  runUrl: string;
}

/**
 * Fetches real failed GitHub Actions workflow runs and their failing job steps
 * so LogSense AI can analyze CI failures without duplicating previously synced runs.
 */
export async function fetchGithubFailedRuns(params: {
  token: string;
  repo: string;
  limit?: number;
}): Promise<GithubSyncPayload[]> {
  const { owner, repo, full } = validateGithubRepo(params.repo);
  const limit = Math.min(10, Math.max(1, params.limit ?? 5));

  const runsRes = await safeIntegrationFetch(
    `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/actions/runs?status=failure&per_page=${limit}`,
    'github',
    {
      method: 'GET',
      headers: githubHeaders(params.token),
    }
  );
  if (!runsRes.ok) {
    throw new Error(safeGithubError(runsRes.status, `Failed to list workflow runs for ${full} (${runsRes.status}).`));
  }

  const runsJson = (await runsRes.json()) as {
    workflow_runs?: Array<{
      id: number;
      name?: string;
      head_branch?: string;
      head_sha?: string;
      event?: string;
      conclusion?: string | null;
      created_at?: string;
      updated_at?: string;
      html_url?: string;
      jobs_url?: string;
      display_title?: string;
    }>;
  };
  const runs = runsJson.workflow_runs ?? [];
  const results: GithubSyncPayload[] = [];

  for (const run of runs) {
    const lines: string[] = [];
    const baseTs = run.updated_at || run.created_at || new Date().toISOString();
    const runSha = (run.head_sha ?? '').slice(0, 7) || 'unknown';
    const workflowName = run.name || 'github-actions';
    lines.push(
      `${baseTs} ERROR [${workflowName}] Workflow run #${run.id} failed branch=${run.head_branch ?? 'unknown'} sha=${runSha} event=${run.event ?? 'unknown'} title="${redactText(run.display_title ?? workflowName)}" url=${run.html_url ?? ''}`
    );

    try {
      const jobsRes = await safeIntegrationFetch(
        `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/actions/runs/${run.id}/jobs?per_page=20`,
        'github',
        {
          method: 'GET',
          headers: githubHeaders(params.token),
        }
      );
      if (jobsRes.ok) {
        const jobsJson = (await jobsRes.json()) as {
          jobs?: Array<{
            name?: string;
            conclusion?: string | null;
            started_at?: string | null;
            completed_at?: string | null;
            steps?: Array<{
              name?: string;
              conclusion?: string | null;
              number?: number;
              completed_at?: string | null;
            }>;
          }>;
        };
        for (const job of jobsJson.jobs ?? []) {
          const jobTs = job.completed_at || job.started_at || baseTs;
          const jobSvc = (job.name || workflowName).replace(/[\[\]]/g, '').slice(0, 48);
          if (job.conclusion === 'failure' || job.conclusion === 'cancelled' || job.conclusion === 'timed_out') {
            lines.push(
              `${jobTs} CRITICAL [${jobSvc}] Job "${redactText(job.name ?? 'job')}" ended with conclusion=${job.conclusion} trace_id=gh-run-${run.id}`
            );
            for (const step of job.steps ?? []) {
              if (step.conclusion === 'failure' || step.conclusion === 'timed_out') {
                const stepTs = step.completed_at || jobTs;
                lines.push(
                  `${stepTs} ERROR [${jobSvc}] Step #${step.number ?? 0} "${redactText(step.name ?? 'step')}" failed conclusion=${step.conclusion} trace_id=gh-run-${run.id}`
                );
              } else if (step.conclusion === 'success') {
                const stepTs = step.completed_at || jobTs;
                lines.push(
                  `${stepTs} INFO [${jobSvc}] Step #${step.number ?? 0} "${redactText(step.name ?? 'step')}" succeeded trace_id=gh-run-${run.id}`
                );
              }
            }
          } else {
            lines.push(
              `${jobTs} INFO [${jobSvc}] Job "${redactText(job.name ?? 'job')}" conclusion=${job.conclusion ?? 'unknown'} trace_id=gh-run-${run.id}`
            );
          }
        }
      }
    } catch {
      lines.push(
        `${baseTs} WARNING [${workflowName}] Unable to fetch detailed job steps for run #${run.id}; preserved run-level failure event.`
      );
    }

    const logText = lines.join('\n');
    const contentHash = crypto
      .createHash('sha256')
      .update(`github-run::${full}::${run.id}::${logText}`, 'utf8')
      .digest('hex');

    results.push({
      externalId: `${full}#${run.id}`,
      sourceName: `gh_${repo}_run_${run.id}.log`.replace(/[^A-Za-z0-9_.-]/g, '_'),
      contentHash,
      logText,
      runCount: runs.length,
      runUrl: run.html_url ?? `https://github.com/${full}/actions/runs/${run.id}`,
    });
  }

  return results;
}

export async function createGithubIssueFromInvestigation(params: {
  token: string;
  repo: string;
  investigation: InvestigationRecord;
}): Promise<{ issueUrl: string; issueNumber: number; title: string }> {
  const { owner, repo, full } = validateGithubRepo(params.repo);
  const { investigation } = params;
  const critCount =
    investigation.summary.severityCounts.CRITICAL +
    investigation.summary.severityCounts.FATAL;
  const errCount = investigation.summary.severityCounts.ERROR;

  const title = redactText(
    `[LogSense] ${investigation.fileName}: ${investigation.rootCauseReport.probableRootCause}`
  ).slice(0, 120);

  const evidenceBullets = investigation.rootCauseReport.supportingEvidence
    .slice(0, 5)
    .map(
      (ev) =>
        `- **L${ev.lineNumber}** (\`${ev.timestamp}\`, \`${ev.level}\`${ev.service ? `, \`${ev.service}\`` : ''}): \`${redactText(ev.excerpt).replace(/`/g, "'").slice(0, 180)}\``
    )
    .join('\n');

  const bodyLines = [
    '## Incident Summary',
    redactText(investigation.rootCauseReport.executiveSummary),
    '',
    '## Severity & Counts',
    `- **Source file:** \`${investigation.fileName}\``,
    `- **Total entries:** ${investigation.summary.totalEntries.toLocaleString()}`,
    `- **Critical / Fatal:** ${critCount}`,
    `- **Errors:** ${errCount}`,
    `- **Warnings:** ${investigation.summary.severityCounts.WARNING}`,
    `- **Confidence:** ${investigation.rootCauseReport.confidence.level} (${investigation.rootCauseReport.confidence.score}%)`,
    '',
    '## Probable Root Cause',
    redactText(investigation.rootCauseReport.probableRootCause),
    '',
    ...(evidenceBullets ? ['## Supporting Evidence (Redacted)', evidenceBullets, ''] : []),
    '_Created via LogSense AI (credentials and PII automatically redacted)._',
  ];

  const res = await safeIntegrationFetch(
    `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues`,
    'github',
    {
      method: 'POST',
      headers: githubHeaders(params.token),
      body: JSON.stringify({
        title,
        body: bodyLines.join('\n'),
        labels: critCount > 0 ? ['incident', 'critical'] : ['incident'],
      }),
    }
  );

  if (!res.ok) {
    throw new Error(
      safeGithubError(res.status, `Failed to create GitHub issue in ${full} (${res.status}).`)
    );
  }
  const issueJson = (await res.json()) as { html_url?: string; number?: number };
  return {
    issueUrl: issueJson.html_url ?? `https://github.com/${full}/issues`,
    issueNumber: issueJson.number ?? 0,
    title,
  };
}

export function verifyGithubWebhookSignature(params: {
  rawBody: Buffer;
  signatureHeader: string | undefined;
  secret: string;
}): boolean {
  const sig = params.signatureHeader?.trim();
  if (!sig || !sig.startsWith('sha256=')) return false;
  const expected =
    'sha256=' +
    crypto.createHmac('sha256', params.secret).update(params.rawBody).digest('hex');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
