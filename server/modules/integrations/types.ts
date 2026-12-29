export type IntegrationProviderId =
  | 'github'
  | 'slack'
  | 'http-ingest'
  | 'jira'
  | 'cloudwatch'
  | 'kubernetes';

export type IntegrationTier = 'live' | 'planned';

export type IntegrationStatus =
  | 'not_configured'
  | 'connected'
  | 'error'
  | 'disabled';

export interface IntegrationPermissionSpec {
  key: string;
  label: string;
  description: string;
  defaultValue: boolean;
}

export interface IntegrationFieldSpec {
  key: string;
  label: string;
  type: 'text' | 'password' | 'select';
  placeholder: string;
  required: boolean;
  secret: boolean;
  helpText?: string;
  options?: Array<{ value: string; label: string }>;
}

export interface IntegrationProviderMeta {
  id: IntegrationProviderId;
  name: string;
  tier: IntegrationTier;
  category: 'Source & CI' | 'Alerting' | 'Log Ingestion' | 'Issue Tracking' | 'Cloud Telemetry' | 'Container Platform';
  description: string;
  capabilities: string[];
  requiredEnvNote: string;
  configFields: IntegrationFieldSpec[];
  permissions: IntegrationPermissionSpec[];
}

export interface StoredIntegrationRow {
  owner_id: string;
  org_id: string;
  provider_id: IntegrationProviderId;
  enabled: number;
  status: IntegrationStatus;
  config_json: string;
  credentials_enc: string | null;
  credential_hint: string | null;
  permissions_json: string;
  last_tested_at: string | null;
  last_sync_at: string | null;
  last_error: string | null;
  updated_at: string;
}

export interface IntegrationPublicState {
  provider: IntegrationProviderMeta;
  enabled: boolean;
  status: IntegrationStatus;
  configured: boolean;
  credentialHint: string | null;
  credentialSource: 'stored' | 'env' | 'none';
  encryptionPersistence: 'persistent-env' | 'ephemeral-memory';
  config: Record<string, string>;
  permissions: Record<string, boolean>;
  lastTestedAt: string | null;
  lastSyncAt: string | null;
  lastError: string | null;
  updatedAt: string | null;
}

export interface IngestApiKeyPublic {
  id: string;
  name: string;
  keyPrefix: string;
  scopes: string[];
  lastUsedAt: string | null;
  createdAt: string;
  revokedAt: string | null;
}

export interface AdapterTestResult {
  ok: boolean;
  message: string;
  details?: Record<string, string | number>;
}
