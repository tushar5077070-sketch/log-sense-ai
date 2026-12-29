import type { IntegrationProviderId, IntegrationProviderMeta } from './types.ts';

export const INTEGRATION_PROVIDERS: IntegrationProviderMeta[] = [
  {
    id: 'github',
    name: 'GitHub',
    tier: 'live',
    category: 'Source & CI',
    description:
      'Sync failed GitHub Actions workflow runs for root-cause analysis and open evidence-backed issues directly from investigations.',
    capabilities: [
      'Verify repository access and token scopes',
      'Ingest failed GitHub Actions workflow runs with deduplication',
      'Create GitHub issues from investigated incidents',
      'Optional HMAC-verified webhook listener',
    ],
    requiredEnvNote: 'Optional — leave unconfigured if you do not need GitHub integration.',
    configFields: [
      {
        key: 'repo',
        label: 'Repository (owner/repo)',
        type: 'text',
        placeholder: 'octocat/payments-api',
        required: true,
        secret: false,
        helpText: 'Target repository for failed Actions sync and issue creation.',
      },
      {
        key: 'token',
        label: 'Personal Access Token',
        type: 'password',
        placeholder: 'Fine-grained PAT (actions:read, issues:write)',
        required: false,
        secret: true,
        helpText: 'Stored encrypted server-side. Leave blank to keep existing token.',
      },
      {
        key: 'webhookSecret',
        label: 'Webhook Signing Secret (optional)',
        type: 'password',
        placeholder: 'Used to verify X-Hub-Signature-256',
        required: false,
        secret: true,
        helpText: 'Optional secret for verifying incoming POST /api/webhooks/github deliveries.',
      },
    ],
    permissions: [
      {
        key: 'syncWorkflowLogs',
        label: 'Sync failed workflow runs',
        description: 'Pull metadata and failure summaries from GitHub Actions runs.',
        defaultValue: true,
      },
      {
        key: 'createIssues',
        label: 'Create GitHub issues',
        description: 'Allow engineers to file redacted incident issues from investigations.',
        defaultValue: false,
      },
      {
        key: 'notifyOnCritical',
        label: 'Accept webhook events',
        description: 'Process incoming failed workflow_run webhooks for this workspace.',
        defaultValue: false,
      },
    ],
  },
  {
    id: 'slack',
    name: 'Slack',
    tier: 'live',
    category: 'Alerting',
    description:
      'Deliver secret-redacted incident alerts and root-cause summaries to your engineering channel using a Slack webhook or bot token.',
    capabilities: [
      'Send live connectivity test alerts',
      'Post redacted incident summaries with severity and counts',
      'Filter alerts to critical/fatal failures only',
      'Support Incoming Webhook URL or Bot Token + Channel ID',
    ],
    requiredEnvNote: 'Optional — leave unconfigured if you do not need Slack alerts.',
    configFields: [
      {
        key: 'authMode',
        label: 'Connection method',
        type: 'select',
        placeholder: 'Choose auth method',
        required: true,
        secret: false,
        options: [
          { value: 'webhook', label: 'Incoming Webhook URL' },
          { value: 'bot', label: 'Bot Token + Channel ID' },
        ],
      },
      {
        key: 'webhookUrl',
        label: 'Incoming Webhook URL',
        type: 'password',
        placeholder: 'https://hooks.slack.com/services/...',
        required: false,
        secret: true,
        helpText: 'Required for webhook mode. Must start with https://hooks.slack.com/.',
      },
      {
        key: 'botToken',
        label: 'Bot Token',
        type: 'password',
        placeholder: 'Bot token with chat:write scope',
        required: false,
        secret: true,
        helpText: 'Required for Bot Token mode. Stored encrypted server-side.',
      },
      {
        key: 'channelId',
        label: 'Channel ID',
        type: 'text',
        placeholder: 'C0123456789',
        required: false,
        secret: false,
        helpText: 'Target Slack channel ID (required for Bot Token mode).',
      },
    ],
    permissions: [
      {
        key: 'sendIncidentAlerts',
        label: 'Send incident notifications',
        description: 'Allow posting investigation summaries to Slack.',
        defaultValue: true,
      },
      {
        key: 'sendCriticalOnly',
        label: 'Critical & fatal only',
        description: 'Restrict automatic Slack alerts to CRITICAL or FATAL incidents.',
        defaultValue: true,
      },
      {
        key: 'includeRootCauseSummary',
        label: 'Include probable root cause',
        description: 'Attach the redacted root-cause summary in alert messages.',
        defaultValue: true,
      },
    ],
  },
  {
    id: 'http-ingest',
    name: 'HTTP Log Ingestion API',
    tier: 'live',
    category: 'Log Ingestion',
    description:
      'Stream application logs from Vector, Fluent Bit, CI pipelines, or curl into POST /api/ingest/logs using scoped, revocable API keys with content deduplication.',
    capabilities: [
      'Bearer API keys stored strictly as SHA-256 hashes',
      'Plain text, JSON array, NDJSON, and structured envelope ingestion',
      'Automatic secret/PII redaction before storage',
      'SHA-256 payload deduplication prevents duplicate investigations',
    ],
    requiredEnvNote: 'Generate scoped API keys directly below (shown once on creation).',
    configFields: [],
    permissions: [
      {
        key: 'allowAsyncAnalysis',
        label: 'Enqueue async analysis',
        description: 'Process ingested payloads through the background analysis queue.',
        defaultValue: true,
      },
      {
        key: 'deduplicateByHash',
        label: 'Deduplicate identical payloads',
        description: 'Skip re-analyzing exact duplicate payloads already ingested.',
        defaultValue: true,
      },
    ],
  },
  {
    id: 'jira',
    name: 'Jira',
    tier: 'planned',
    category: 'Issue Tracking',
    description:
      'Adapter contract ready for linking investigations to Jira issues and syncing resolution status across engineering sprints.',
    capabilities: [
      'Planned: Create Jira Bug/Incident tickets from verified root causes',
      'Planned: Bi-directional status sync (Open / Investigating / Resolved)',
    ],
    requiredEnvNote: 'Planned — requires JIRA_BASE_URL, JIRA_EMAIL, JIRA_API_TOKEN',
    configFields: [],
    permissions: [
      {
        key: 'createTickets',
        label: 'Create tickets',
        description: 'Allow creating Jira issues from LogSense investigations.',
        defaultValue: false,
      },
      {
        key: 'syncStatus',
        label: 'Sync resolution status',
        description: 'Update ticket state when an investigation is resolved.',
        defaultValue: false,
      },
    ],
  },
  {
    id: 'cloudwatch',
    name: 'AWS CloudWatch',
    tier: 'planned',
    category: 'Cloud Telemetry',
    description:
      'Adapter contract ready for pulling filtered CloudWatch Logs streams using least-privilege IAM read-only roles.',
    capabilities: [
      'Planned: Pull CloudWatch log groups incrementally via sequence tokens',
      'Planned: IAM role assumption with logs:FilterLogEvents read-only scope',
    ],
    requiredEnvNote: 'Planned — requires AWS_REGION, read-only IAM credentials, log group allowlist',
    configFields: [],
    permissions: [
      {
        key: 'readLogStreams',
        label: 'Read log groups',
        description: 'Fetch filtered log events from approved CloudWatch log groups.',
        defaultValue: false,
      },
    ],
  },
  {
    id: 'kubernetes',
    name: 'Kubernetes',
    tier: 'planned',
    category: 'Container Platform',
    description:
      'Adapter contract ready for ingesting pod crash logs and warning events via the HTTP Log Ingestion API or a read-only ClusterRole agent.',
    capabilities: [
      'Available today via Fluent Bit / Vector forwarding to HTTP Log Ingestion API',
      'Planned: Direct namespace-scoped pod log & event collector',
    ],
    requiredEnvNote: 'Tip: forward Kubernetes pod logs today using HTTP Log Ingestion API above.',
    configFields: [],
    permissions: [
      {
        key: 'readPodLogs',
        label: 'Read pod logs',
        description: 'Stream container logs from selected namespaces.',
        defaultValue: false,
      },
    ],
  },
];

const PROVIDER_MAP = new Map<IntegrationProviderId, IntegrationProviderMeta>(
  INTEGRATION_PROVIDERS.map((p) => [p.id, p])
);

export function getProviderMeta(id: string): IntegrationProviderMeta | undefined {
  return PROVIDER_MAP.get(id as IntegrationProviderId);
}

export function getDefaultPermissions(meta: IntegrationProviderMeta): Record<string, boolean> {
  const out: Record<string, boolean> = {};
  for (const perm of meta.permissions) {
    out[perm.key] = perm.defaultValue;
  }
  return out;
}
