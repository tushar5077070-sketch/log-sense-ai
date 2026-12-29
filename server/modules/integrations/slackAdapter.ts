import type { InvestigationRecord } from '../../../src/types/logsense.ts';
import { redactText } from '../secretRedactor.ts';
import { safeIntegrationFetch } from './safeFetch.ts';
import type { AdapterTestResult } from './types.ts';

export interface SlackCredentials {
  authMode: 'webhook' | 'bot';
  webhookUrl?: string;
  botToken?: string;
  channelId?: string;
}

function safeSlackError(status: number, apiError?: string): string {
  if (apiError === 'invalid_auth' || status === 401) {
    return 'Slack authentication failed. Verify your Bot Token or Incoming Webhook URL.';
  }
  if (apiError === 'channel_not_found') {
    return 'Slack channel not found. Confirm the Channel ID and invite the Slack app to that channel.';
  }
  if (apiError === 'not_in_channel') {
    return 'Slack bot is not a member of the target channel. Invite the app in Slack and retry.';
  }
  if (apiError === 'missing_scope') {
    return 'Slack token is missing the required chat:write scope.';
  }
  if (status === 403 || status === 404) {
    return 'Slack rejected the webhook URL (check that the webhook is still active).';
  }
  return apiError ? `Slack API error: ${apiError}` : `Slack request failed (${status}).`;
}

async function postSlackBlocks(
  creds: SlackCredentials,
  text: string,
  blocks: Array<Record<string, unknown>>
): Promise<AdapterTestResult> {
  if (creds.authMode === 'webhook') {
    if (!creds.webhookUrl?.trim()) {
      return { ok: false, message: 'No Slack webhook URL configured.' };
    }
    const res = await safeIntegrationFetch(creds.webhookUrl.trim(), 'slack-webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text, blocks }),
    });
    if (!res.ok) {
      return { ok: false, message: safeSlackError(res.status) };
    }
    return { ok: true, message: 'Message delivered to Slack via Incoming Webhook.' };
  }

  if (!creds.botToken?.trim() || !creds.channelId?.trim()) {
    return { ok: false, message: 'Bot Token and Channel ID are both required for Bot Token mode.' };
  }

  const res = await safeIntegrationFetch('https://slack.com/api/chat.postMessage', 'slack-api', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${creds.botToken.trim()}`,
      'Content-Type': 'application/json; charset=utf-8',
    },
    body: JSON.stringify({
      channel: creds.channelId.trim(),
      text,
      blocks,
      unfurl_links: false,
      unfurl_media: false,
    }),
  });
  const json = (await res.json().catch(() => ({}))) as { ok?: boolean; error?: string; ts?: string };
  if (!res.ok || !json.ok) {
    return { ok: false, message: safeSlackError(res.status, json.error) };
  }
  return {
    ok: true,
    message: `Message posted to Slack channel ${creds.channelId.trim()}.`,
    details: json.ts ? { messageTs: json.ts } : undefined,
  };
}

export async function testSlackConnection(
  creds: SlackCredentials,
  options?: { sendTestMessage?: boolean }
): Promise<AdapterTestResult> {
  if (creds.authMode === 'bot') {
    if (!creds.botToken?.trim()) {
      return { ok: false, message: 'Slack Bot Token is missing.' };
    }
    const authRes = await safeIntegrationFetch('https://slack.com/api/auth.test', 'slack-api', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${creds.botToken.trim()}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
    });
    const authJson = (await authRes.json().catch(() => ({}))) as {
      ok?: boolean;
      error?: string;
      team?: string;
      user?: string;
    };
    if (!authRes.ok || !authJson.ok) {
      return { ok: false, message: safeSlackError(authRes.status, authJson.error) };
    }

    if (options?.sendTestMessage && creds.channelId?.trim()) {
      return postSlackBlocks(
        creds,
        'LogSense AI connection test succeeded.',
        [
          {
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `*LogSense AI* connected to workspace *${authJson.team ?? 'Slack'}* successfully. Redacted incident alerts are ready.`,
            },
          },
        ]
      );
    }

    return {
      ok: true,
      message: `Authenticated with Slack workspace "${authJson.team ?? 'unknown'}" as @${authJson.user ?? 'bot'}.`,
      details: {
        team: authJson.team ?? 'unknown',
        botUser: authJson.user ?? 'bot',
      },
    };
  }

  if (!creds.webhookUrl?.trim()) {
    return { ok: false, message: 'Slack Incoming Webhook URL is missing.' };
  }
  return postSlackBlocks(
    creds,
    'LogSense AI Slack webhook verification passed.',
    [
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: '*LogSense AI* connection verified. Redacted incident notifications are active for this channel.',
        },
      },
    ]
  );
}

export async function sendSlackIncidentAlert(params: {
  creds: SlackCredentials;
  investigation: InvestigationRecord;
  includeRootCauseSummary: boolean;
  appUrl?: string;
}): Promise<AdapterTestResult> {
  const { investigation, creds, includeRootCauseSummary, appUrl } = params;
  const critCount =
    investigation.summary.severityCounts.CRITICAL +
    investigation.summary.severityCounts.FATAL;
  const errCount = investigation.summary.severityCounts.ERROR;
  const warnCount = investigation.summary.severityCounts.WARNING;
  const severityTag = critCount > 0 ? 'CRITICAL' : errCount > 0 ? 'ERROR' : 'INFO';

  const safeRootCause = redactText(investigation.rootCauseReport.probableRootCause).slice(0, 600);
  const safeFile = redactText(investigation.fileName).slice(0, 120);
  const deepLink = appUrl
    ? `${appUrl.replace(/\/+$/, '')}/?view=ai-investigation&id=${encodeURIComponent(investigation.id)}`
    : null;

  const blocks: Array<Record<string, unknown>> = [
    {
      type: 'header',
      text: {
        type: 'plain_text',
        text: `[${severityTag}] LogSense Incident: ${safeFile}`.slice(0, 145),
        emoji: false,
      },
    },
    {
      type: 'section',
      fields: [
        { type: 'mrkdwn', text: `*Critical / Fatal:*\n${critCount}` },
        { type: 'mrkdwn', text: `*Errors / Warnings:*\n${errCount} / ${warnCount}` },
        { type: 'mrkdwn', text: `*Status:*\n${investigation.status}` },
        {
          type: 'mrkdwn',
          text: `*Confidence:*\n${investigation.rootCauseReport.confidence.level} (${investigation.rootCauseReport.confidence.score}%)`,
        },
      ],
    },
  ];

  if (includeRootCauseSummary) {
    blocks.push({
      type: 'section',
      text: {
        type: 'mrkdwn',
        text: `*Probable Root Cause (redacted):*\n${safeRootCause}`,
      },
    });
  }

  if (deepLink) {
    blocks.push({
      type: 'context',
      elements: [
        {
          type: 'mrkdwn',
          text: `<${deepLink}|Open investigation in LogSense AI>`,
        },
      ],
    });
  }

  return postSlackBlocks(
    creds,
    `[${severityTag}] LogSense Incident in ${safeFile}: ${critCount} critical, ${errCount} error`,
    blocks
  );
}
