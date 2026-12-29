import {
  countIngestedEvents,
  deleteStoredIntegration,
  getStoredIntegration,
  listIngestApiKeys,
  listStoredIntegrations,
  upsertStoredIntegration,
} from '../database.ts';
import {
  buildCredentialHint,
  decryptCredentials,
  encryptCredentials,
  getEncryptionPersistenceMode,
} from './credentialStore.ts';
import { validateGithubRepo } from './githubAdapter.ts';
import { getDefaultPermissions, getProviderMeta, INTEGRATION_PROVIDERS } from './registry.ts';
import type {
  IntegrationProviderId,
  IntegrationPublicState,
  StoredIntegrationRow,
} from './types.ts';

function parseJsonRecord<T>(raw: string | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as T;
    }
  } catch {
    // ignore malformed json
  }
  return fallback;
}

export function getEffectiveCredentials(
  row: StoredIntegrationRow | null,
  _providerId: IntegrationProviderId
): { credentials: Record<string, string>; source: 'stored' | 'env' | 'none' } {
  const stored = decryptCredentials(row?.credentials_enc) ?? {};
  if (Object.keys(stored).length > 0) return { credentials: stored, source: 'stored' };
  return { credentials: {}, source: 'none' };
}

export function toPublicIntegrationState(
  ownerId: string,
  orgId: string,
  providerId: IntegrationProviderId,
  row: StoredIntegrationRow | null
): IntegrationPublicState {
  const meta = getProviderMeta(providerId)!;
  const defaultPerms = getDefaultPermissions(meta);
  const savedPerms = parseJsonRecord<Record<string, boolean>>(row?.permissions_json, {});
  const permissions: Record<string, boolean> = { ...defaultPerms };
  for (const perm of meta.permissions) {
    if (typeof savedPerms[perm.key] === 'boolean') {
      permissions[perm.key] = savedPerms[perm.key];
    }
  }

  const config = parseJsonRecord<Record<string, string>>(row?.config_json, {});
  const { credentials, source } = getEffectiveCredentials(row, providerId);

  let configured = false;
  let credentialHint: string | null = row?.credential_hint ?? null;
  let status = row?.status ?? 'not_configured';

  if (providerId === 'github') {
    const hasToken = Boolean(credentials.token?.trim());
    const hasRepo = Boolean(config.repo?.trim());
    configured = hasToken && hasRepo;
    if (!credentialHint && hasToken) {
      credentialHint = buildCredentialHint(credentials.token, 'token');
    }
  } else if (providerId === 'slack') {
    const mode = config.authMode === 'bot' ? 'bot' : 'webhook';
    const hasWebhook = Boolean(credentials.webhookUrl?.trim());
    const hasBot = Boolean(credentials.botToken?.trim()) && Boolean(config.channelId?.trim());
    configured = mode === 'bot' ? hasBot : hasWebhook;
    if (!credentialHint) {
      credentialHint = hasBot
        ? buildCredentialHint(credentials.botToken, 'bot')
        : hasWebhook
          ? buildCredentialHint(credentials.webhookUrl, 'webhook')
          : null;
    }
  } else if (providerId === 'http-ingest') {
    const activeKeys = listIngestApiKeys(ownerId, orgId).filter((k) => !k.revokedAt);
    configured = activeKeys.length > 0;
    credentialHint = configured ? `${activeKeys.length} active API key(s)` : null;
    status = configured ? 'connected' : 'not_configured';
  }

  if (meta.tier === 'planned') {
    status = 'not_configured';
    configured = false;
    credentialHint = null;
  } else if (!configured && status === 'connected') {
    status = 'not_configured';
  }

  const enabled = row ? Boolean(row.enabled) : providerId === 'http-ingest' && configured;
  if (meta.tier === 'live' && providerId !== 'http-ingest' && row && !enabled && configured) {
    status = 'disabled';
  }

  return {
    provider: meta,
    enabled,
    status,
    configured,
    credentialHint,
    credentialSource: meta.tier === 'planned' ? 'none' : source,
    encryptionPersistence: getEncryptionPersistenceMode(),
    config,
    permissions,
    lastTestedAt: row?.last_tested_at ?? null,
    lastSyncAt: row?.last_sync_at ?? null,
    lastError: row?.last_error ?? null,
    updatedAt: row?.updated_at ?? null,
  };
}

export function listIntegrationsOverview(ownerId: string, orgId: string) {
  const rows = listStoredIntegrations(ownerId, orgId);
  const byId = new Map(rows.map((r) => [r.provider_id, r]));
  const integrations = INTEGRATION_PROVIDERS.map((meta) =>
    toPublicIntegrationState(ownerId, orgId, meta.id, byId.get(meta.id) ?? null)
  );
  const ingestKeys = listIngestApiKeys(ownerId, orgId);
  return {
    integrations,
    ingestKeys,
    deduplicatedEventsCount: countIngestedEvents(ownerId, orgId),
    encryptionPersistence: getEncryptionPersistenceMode(),
  };
}

export function saveIntegrationConfig(params: {
  ownerId: string;
  orgId: string;
  providerId: IntegrationProviderId;
  enabled?: boolean;
  config?: Record<string, unknown>;
  secrets?: Record<string, unknown>;
  permissions?: Record<string, unknown>;
}): IntegrationPublicState {
  const meta = getProviderMeta(params.providerId);
  if (!meta) {
    throw new Error('Unknown integration provider.');
  }
  if (meta.tier === 'planned') {
    throw new Error(`${meta.name} adapter is not yet enabled in this deployment.`);
  }

  const existing = getStoredIntegration(params.ownerId, params.orgId, params.providerId);
  const existingConfig = parseJsonRecord<Record<string, string>>(existing?.config_json, {});
  const existingPerms = parseJsonRecord<Record<string, boolean>>(
    existing?.permissions_json,
    getDefaultPermissions(meta)
  );
  const existingCreds = decryptCredentials(existing?.credentials_enc) ?? {};

  const nextConfig: Record<string, string> = { ...existingConfig };
  const nextCreds: Record<string, string> = { ...existingCreds };
  const nextPerms: Record<string, boolean> = {
    ...getDefaultPermissions(meta),
    ...existingPerms,
  };

  if (params.config) {
    for (const field of meta.configFields) {
      if (field.secret) continue;
      if (params.config[field.key] !== undefined) {
        const val = String(params.config[field.key] ?? '').trim();
        if (params.providerId === 'github' && field.key === 'repo' && val) {
          nextConfig.repo = validateGithubRepo(val).full;
        } else if (field.type === 'select' && field.options && val) {
          if (!field.options.some((o) => o.value === val)) {
            throw new Error(`Invalid option for ${field.label}.`);
          }
          nextConfig[field.key] = val;
        } else {
          nextConfig[field.key] = val.slice(0, 240);
        }
      }
    }
  }

  if (params.secrets) {
    for (const field of meta.configFields) {
      if (!field.secret) continue;
      const raw = params.secrets[field.key];
      if (typeof raw === 'string' && raw.trim().length > 0) {
        const val = raw.trim();
        if (params.providerId === 'slack' && field.key === 'webhookUrl') {
          let parsed: URL;
          try {
            parsed = new URL(val);
          } catch {
            throw new Error('Slack Webhook URL must be a valid HTTPS URL.');
          }
          if (parsed.protocol !== 'https:' || parsed.hostname.toLowerCase() !== 'hooks.slack.com') {
            throw new Error('Slack Webhook URL must use https://hooks.slack.com/.');
          }
        }
        nextCreds[field.key] = val.slice(0, 1024);
      }
    }
  }

  if (params.permissions) {
    for (const perm of meta.permissions) {
      if (typeof params.permissions[perm.key] === 'boolean') {
        nextPerms[perm.key] = params.permissions[perm.key] as boolean;
      }
    }
  }

  let credentialHint: string | null = existing?.credential_hint ?? null;
  if (params.providerId === 'github' && nextCreds.token) {
    credentialHint = buildCredentialHint(nextCreds.token, 'token');
  } else if (params.providerId === 'slack') {
    const mode = nextConfig.authMode === 'bot' ? 'bot' : 'webhook';
    nextConfig.authMode = mode;
    if (mode === 'bot' && nextCreds.botToken) {
      credentialHint = buildCredentialHint(nextCreds.botToken, 'bot');
    } else if (mode === 'webhook' && nextCreds.webhookUrl) {
      credentialHint = buildCredentialHint(nextCreds.webhookUrl, 'webhook');
    }
  }

  const hasCreds = Object.keys(nextCreds).length > 0;
  const credentialsEnc = hasCreds ? encryptCredentials(nextCreds) : null;
  const enabled = params.enabled !== undefined ? params.enabled : existing ? Boolean(existing.enabled) : true;

  // Never falsely mark an integration "connected" just because config was saved.
  // It only becomes "connected" after a real live connection test succeeds.
  const statusChanged =
    params.config !== undefined || params.secrets !== undefined;
  const nextStatus = !enabled
    ? 'disabled'
    : statusChanged
      ? 'not_configured'
      : existing?.status ?? 'not_configured';

  const saved = upsertStoredIntegration({
    ownerId: params.ownerId,
    orgId: params.orgId,
    providerId: params.providerId,
    enabled,
    status: nextStatus,
    config: nextConfig,
    credentialsEnc,
    credentialHint,
    permissions: nextPerms,
    lastError: statusChanged ? null : existing?.last_error ?? null,
  });

  return toPublicIntegrationState(params.ownerId, params.orgId, params.providerId, saved);
}

export function disconnectIntegration(
  ownerId: string,
  orgId: string,
  providerId: IntegrationProviderId
): boolean {
  return deleteStoredIntegration(ownerId, orgId, providerId);
}
