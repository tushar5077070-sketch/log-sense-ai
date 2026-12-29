import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cloud,
  Copy,
  ExternalLink,
  GitBranch,
  KeyRound,
  Layers,
  Lock,
  MessageSquare,
  RefreshCw,
  Send,
  ShieldCheck,
  Terminal,
  Ticket,
  Trash2,
  XCircle,
} from 'lucide-react';
import type {
  IngestApiKeyPublic,
  IntegrationProviderId,
  IntegrationPublicState,
  IntegrationsOverviewResponse,
} from '../types/logsense';
import { copyTextToClipboard } from '../lib/clipboard';
import { SectionCard } from './ui/DesignSystem';

interface IntegrationsPanelProps {
  onNotify?: (variant: 'success' | 'error' | 'info', title: string, description?: string) => void;
  onOpenInvestigation?: (id: string) => void;
  onIntegrationsChanged?: (overview: IntegrationsOverviewResponse) => void;
}

const PROVIDER_ICONS: Record<IntegrationProviderId, typeof GitBranch> = {
  github: GitBranch,
  slack: MessageSquare,
  'http-ingest': Terminal,
  jira: Ticket,
  cloudwatch: Cloud,
  kubernetes: Layers,
};

function StatusIndicator({
  status,
  tier,
}: {
  status: IntegrationPublicState['status'];
  tier: IntegrationPublicState['provider']['tier'];
}) {
  if (tier === 'planned') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f5f6f8] dark:bg-[#161a23] px-2 py-0.5 text-[11px] font-medium text-neutral-600 dark:text-[#8693ab]">
        <span className="h-1.5 w-1.5 rounded-full bg-neutral-400 dark:bg-[#5c677d]" />
        Planned
      </span>
    );
  }
  if (status === 'connected') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
        <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
        Connected
      </span>
    );
  }
  if (status === 'error') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded border border-red-500/35 bg-red-500/10 px-2 py-0.5 text-[11px] font-medium text-red-700 dark:text-red-400">
        <span className="h-1.5 w-1.5 rounded-full bg-red-500" />
        Error
      </span>
    );
  }
  if (status === 'disabled') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-400">
        <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
        Disabled
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f5f6f8] dark:bg-[#161a23] px-2 py-0.5 text-[11px] font-medium text-neutral-600 dark:text-[#94a0b8]">
      <span className="h-1.5 w-1.5 rounded-full bg-neutral-400 dark:bg-[#5c677d]" />
      Not configured
    </span>
  );
}

function PermissionSwitch({
  checked,
  label,
  description,
  disabled,
  onToggle,
}: {
  checked: boolean;
  label: string;
  description: string;
  disabled?: boolean;
  onToggle: () => void;
}) {
  return (
    <div className="flex items-start justify-between gap-4 py-2">
      <div className="min-w-0">
        <p className="text-xs font-medium text-neutral-900 dark:text-[#e6eaf2]">{label}</p>
        <p className="text-[11px] leading-relaxed text-neutral-500 dark:text-[#8693ab]">
          {description}
        </p>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        onClick={onToggle}
        className={`relative mt-0.5 inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors disabled:opacity-50 ${
          checked ? 'bg-blue-600' : 'bg-neutral-300 dark:bg-[#2f3747]'
        }`}
      >
        <span
          className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
            checked ? 'translate-x-[18px]' : 'translate-x-1'
          }`}
        />
      </button>
    </div>
  );
}

export function IntegrationsPanel({
  onNotify,
  onOpenInvestigation,
  onIntegrationsChanged,
}: IntegrationsPanelProps) {
  const [overview, setOverview] = useState<IntegrationsOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({
    github: true,
    slack: true,
    'http-ingest': true,
  });

  // Draft non-secret config, secret inputs (always cleared after save), and permissions per provider
  const [draftConfig, setDraftConfig] = useState<Record<string, Record<string, string>>>({});
  const [draftSecrets, setDraftSecrets] = useState<Record<string, Record<string, string>>>({});
  const [draftPerms, setDraftPerms] = useState<Record<string, Record<string, boolean>>>({});
  const [draftEnabled, setDraftEnabled] = useState<Record<string, boolean>>({});
  const [busyAction, setBusyAction] = useState<Record<string, string | null>>({});
  const [actionFeedback, setActionFeedback] = useState<
    Record<string, { ok: boolean; message: string; investigationId?: string } | null>
  >({});

  // HTTP Log Ingestion API key state
  const [newKeyName, setNewKeyName] = useState('');
  const [creatingKey, setCreatingKey] = useState(false);
  const [revealedKey, setRevealedKey] = useState<{ name: string; rawKey: string } | null>(null);
  const [revokingKeyId, setRevokingKeyId] = useState<string | null>(null);

  const origin = typeof window !== 'undefined' ? window.location.origin : '';
  const ingestEndpoint = `${origin}/api/ingest/logs`;
  const githubWebhookEndpoint = `${origin}/api/webhooks/github`;

  const hydrateDrafts = useCallback((data: IntegrationsOverviewResponse) => {
    const nextCfg: Record<string, Record<string, string>> = {};
    const nextPerms: Record<string, Record<string, boolean>> = {};
    const nextEnabled: Record<string, boolean> = {};
    for (const item of data.integrations) {
      const id = item.provider.id;
      nextCfg[id] = { ...item.config };
      if (id === 'slack' && !nextCfg[id].authMode) {
        nextCfg[id].authMode = 'webhook';
      }
      nextPerms[id] = { ...item.permissions };
      nextEnabled[id] = item.enabled;
    }
    setDraftConfig(nextCfg);
    setDraftPerms(nextPerms);
    setDraftEnabled(nextEnabled);
  }, []);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const res = await fetch('/api/integrations');
      const data = (await res.json()) as IntegrationsOverviewResponse & { error?: string };
      if (!res.ok) {
        throw new Error(data.error ?? 'Failed to load integrations.');
      }
      setOverview(data);
      hydrateDrafts(data);
      onIntegrationsChanged?.(data);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to reach integrations API.');
    } finally {
      setLoading(false);
    }
  }, [hydrateDrafts, onIntegrationsChanged]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const applyUpdatedIntegration = useCallback(
    (updated: IntegrationPublicState) => {
      setOverview((prev) => {
        if (!prev) return prev;
        const next: IntegrationsOverviewResponse = {
          ...prev,
          integrations: prev.integrations.map((i) =>
            i.provider.id === updated.provider.id ? updated : i
          ),
        };
        onIntegrationsChanged?.(next);
        return next;
      });
      setDraftConfig((prev) => ({ ...prev, [updated.provider.id]: { ...updated.config } }));
      setDraftPerms((prev) => ({ ...prev, [updated.provider.id]: { ...updated.permissions } }));
      setDraftEnabled((prev) => ({ ...prev, [updated.provider.id]: updated.enabled }));
    },
    [onIntegrationsChanged]
  );

  const handleCopy = async (text: string, label: string) => {
    const ok = await copyTextToClipboard(text);
    if (ok) {
      onNotify?.('success', `${label} copied`);
    } else {
      onNotify?.('error', 'Clipboard unavailable', `Copy manually: ${label}`);
    }
  };

  const handleSave = async (providerId: IntegrationProviderId) => {
    setBusyAction((prev) => ({ ...prev, [providerId]: 'save' }));
    setActionFeedback((prev) => ({ ...prev, [providerId]: null }));
    try {
      const secretsToSend: Record<string, string> = {};
      for (const [k, v] of Object.entries(draftSecrets[providerId] ?? {})) {
        if (v.trim()) secretsToSend[k] = v.trim();
      }
      const res = await fetch(`/api/integrations/${providerId}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled: draftEnabled[providerId] ?? true,
          config: draftConfig[providerId] ?? {},
          secrets: Object.keys(secretsToSend).length > 0 ? secretsToSend : undefined,
          permissions: draftPerms[providerId] ?? {},
        }),
      });
      const data = (await res.json()) as { integration?: IntegrationPublicState; error?: string };
      if (!res.ok || !data.integration) {
        throw new Error(data.error ?? 'Could not save integration settings.');
      }
      // Clear secret inputs immediately so credentials do not linger in DOM/state
      setDraftSecrets((prev) => ({ ...prev, [providerId]: {} }));
      applyUpdatedIntegration(data.integration);
      setActionFeedback((prev) => ({
        ...prev,
        [providerId]: {
          ok: true,
          message:
            providerId === 'http-ingest'
              ? 'Ingestion permissions saved.'
              : 'Configuration saved securely. Run "Test connection" to verify live access.',
        },
      }));
      onNotify?.('success', `${data.integration.provider.name} configuration saved`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Save failed.';
      setActionFeedback((prev) => ({ ...prev, [providerId]: { ok: false, message: msg } }));
      onNotify?.('error', 'Save failed', msg);
    } finally {
      setBusyAction((prev) => ({ ...prev, [providerId]: null }));
    }
  };

  const handleTest = async (providerId: IntegrationProviderId, sendTestMessage = false) => {
    setBusyAction((prev) => ({ ...prev, [providerId]: sendTestMessage ? 'send-test' : 'test' }));
    setActionFeedback((prev) => ({ ...prev, [providerId]: null }));
    try {
      const res = await fetch(`/api/integrations/${providerId}/test`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sendTestMessage }),
      });
      const data = (await res.json()) as {
        ok?: boolean;
        message?: string;
        error?: string;
        integration?: IntegrationPublicState;
      };
      if (data.integration) applyUpdatedIntegration(data.integration);
      if (!res.ok || !data.ok) {
        const msg = data.message ?? data.error ?? 'Connection test failed.';
        setActionFeedback((prev) => ({ ...prev, [providerId]: { ok: false, message: msg } }));
        onNotify?.('error', 'Connection test failed', msg);
        return;
      }
      const msg = data.message ?? 'Connection verified.';
      setActionFeedback((prev) => ({ ...prev, [providerId]: { ok: true, message: msg } }));
      onNotify?.('success', 'Connection verified', msg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Connection test failed.';
      setActionFeedback((prev) => ({ ...prev, [providerId]: { ok: false, message: msg } }));
      onNotify?.('error', 'Connection test failed', msg);
    } finally {
      setBusyAction((prev) => ({ ...prev, [providerId]: null }));
    }
  };

  const handleGithubSync = async () => {
    setBusyAction((prev) => ({ ...prev, github: 'sync' }));
    setActionFeedback((prev) => ({ ...prev, github: null }));
    try {
      const res = await fetch('/api/integrations/github/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ limit: 5 }),
      });
      const data = (await res.json()) as {
        ok?: boolean;
        fetchedCount?: number;
        syncedCount?: number;
        skippedDuplicates?: number;
        investigationIds?: string[];
        integration?: IntegrationPublicState;
        error?: string;
      };
      if (!res.ok || !data.ok) {
        throw new Error(data.error ?? 'GitHub workflow sync failed.');
      }
      if (data.integration) applyUpdatedIntegration(data.integration);
      const synced = data.syncedCount ?? 0;
      const skipped = data.skippedDuplicates ?? 0;
      const msg =
        synced > 0
          ? `Synced ${synced} failed workflow run(s) (${skipped} duplicate skipped).`
          : `No new failed workflow runs (${skipped} already synced).`;
      setActionFeedback((prev) => ({
        ...prev,
        github: {
          ok: true,
          message: msg,
          investigationId: data.investigationIds?.[0],
        },
      }));
      onNotify?.('success', 'GitHub sync complete', msg);
      await loadOverview();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'GitHub workflow sync failed.';
      setActionFeedback((prev) => ({ ...prev, github: { ok: false, message: msg } }));
      onNotify?.('error', 'GitHub sync failed', msg);
    } finally {
      setBusyAction((prev) => ({ ...prev, github: null }));
    }
  };

  const handleDisconnect = async (item: IntegrationPublicState) => {
    const providerId = item.provider.id;
    setBusyAction((prev) => ({ ...prev, [providerId]: 'disconnect' }));
    setActionFeedback((prev) => ({ ...prev, [providerId]: null }));
    try {
      const res = await fetch(`/api/integrations/${providerId}`, { method: 'DELETE' });
      const data = (await res.json()) as { integration?: IntegrationPublicState; error?: string };
      if (!res.ok || !data.integration) {
        throw new Error(data.error ?? 'Failed to disconnect integration.');
      }
      setDraftSecrets((prev) => ({ ...prev, [providerId]: {} }));
      applyUpdatedIntegration(data.integration);
      setActionFeedback((prev) => ({
        ...prev,
        [providerId]: { ok: true, message: 'Stored credentials deleted and disconnected.' },
      }));
      onNotify?.('info', `${item.provider.name} disconnected`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Disconnect failed.';
      setActionFeedback((prev) => ({ ...prev, [providerId]: { ok: false, message: msg } }));
      onNotify?.('error', 'Disconnect failed', msg);
    } finally {
      setBusyAction((prev) => ({ ...prev, [providerId]: null }));
    }
  };

  const handleCreateIngestKey = async () => {
    const trimmed = newKeyName.trim();
    if (!trimmed) return;
    setCreatingKey(true);
    try {
      const res = await fetch('/api/integrations/http-ingest/keys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: trimmed }),
      });
      const data = (await res.json()) as {
        apiKey?: string;
        keyMeta?: IngestApiKeyPublic;
        error?: string;
      };
      if (!res.ok || !data.apiKey) {
        throw new Error(data.error ?? 'Could not create API key.');
      }
      setRevealedKey({ name: data.keyMeta?.name ?? trimmed, rawKey: data.apiKey });
      setNewKeyName('');
      await loadOverview();
      onNotify?.('success', 'API key generated', 'Copy it now — it will not be shown again.');
    } catch (err) {
      onNotify?.('error', 'Key creation failed', err instanceof Error ? err.message : undefined);
    } finally {
      setCreatingKey(false);
    }
  };

  const handleRevokeKey = async (keyId: string) => {
    setRevokingKeyId(keyId);
    try {
      const res = await fetch(`/api/integrations/http-ingest/keys/${keyId}`, {
        method: 'DELETE',
      });
      if (!res.ok) {
        const data = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(data.error ?? 'Failed to revoke API key.');
      }
      await loadOverview();
      onNotify?.('info', 'Ingestion API key revoked');
    } catch (err) {
      onNotify?.('error', 'Revoke failed', err instanceof Error ? err.message : undefined);
    } finally {
      setRevokingKeyId(null);
    }
  };

  if (loading && !overview) {
    return (
      <div className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] p-6 text-xs text-neutral-600 dark:text-[#94a0b8]">
        Loading infrastructure integrations...
      </div>
    );
  }

  if (loadError && !overview) {
    return (
      <div className="rounded-lg border border-red-500/35 bg-red-500/10 p-4 text-xs text-red-700 dark:text-red-300 flex items-center justify-between gap-4">
        <span>{loadError}</span>
        <button
          type="button"
          onClick={() => void loadOverview()}
          className="rounded-md border border-red-500/40 px-3 py-1 font-medium hover:bg-red-500/10"
        >
          Retry
        </button>
      </div>
    );
  }

  if (!overview) return null;

  const liveIntegrations = overview.integrations.filter((i) => i.provider.tier === 'live');
  const plannedIntegrations = overview.integrations.filter((i) => i.provider.tier === 'planned');
  const curlExample = `curl -X POST "${ingestEndpoint}" \\
  -H "Authorization: Bearer YOUR_LS_LIVE_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"source":"payments-api.log","content":"2026-12-28T10:00:00Z ERROR [payments-api] Upstream timeout connecting to db"}'`;

  return (
    <div className="space-y-5">
      {/* Honest credential storage security note */}
      <div className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] px-4 py-3 flex items-start gap-3">
        <ShieldCheck className="h-4 w-4 shrink-0 mt-0.5 text-emerald-600 dark:text-emerald-400" />
        <div className="space-y-1 text-xs text-neutral-600 dark:text-[#94a0b8]">
          <p className="font-medium text-neutral-900 dark:text-[#e6eaf2]">
            Encrypted server-side credentials · Least-privilege permissions
          </p>
          <p className="leading-relaxed">
            Tokens and webhooks are encrypted with AES-256-GCM before storage, masked in the UI,
            never forwarded to Gemini, and only marked <strong className="text-neutral-800 dark:text-[#c7d0e0]">Connected</strong> after a live check succeeds.
          </p>
          {overview.encryptionPersistence === 'ephemeral-memory' && (
            <p className="pt-0.5 text-[11px] text-neutral-500 dark:text-[#8693ab]">
              No external secrets are required or configured on the server. Any credentials you
              choose to enter here are encrypted with an ephemeral in-memory key for this session.
            </p>
          )}
        </div>
      </div>

      {/* Live Infrastructure Integrations */}
      <div className="space-y-3">
        <div className="flex items-center justify-between px-0.5">
          <h3 className="font-display text-xs font-semibold uppercase tracking-wider text-neutral-500 dark:text-[#8693ab]">
            Available integrations ({liveIntegrations.length})
          </h3>
          <span className="font-mono text-[11px] tabular-nums text-neutral-500 dark:text-[#7a869e]">
            {overview.deduplicatedEventsCount} deduplicated event(s) tracked
          </span>
        </div>

        {liveIntegrations.map((item) => {
          const id = item.provider.id;
          const Icon = PROVIDER_ICONS[id];
          const isOpen = Boolean(expanded[id]);
          const isBusy = busyAction[id];
          const feedback = actionFeedback[id];
          const cfg = draftConfig[id] ?? {};
          const secrets = draftSecrets[id] ?? {};
          const perms = draftPerms[id] ?? {};
          const enabled = draftEnabled[id] ?? item.enabled;
          const slackMode = id === 'slack' ? (cfg.authMode === 'bot' ? 'bot' : 'webhook') : null;

          return (
            <section
              key={id}
              className="rounded-lg border border-[#e3e7ed] dark:border-[#232936] bg-white dark:bg-[#10131a] overflow-hidden"
            >
              {/* Card Header */}
              <button
                type="button"
                aria-expanded={isOpen}
                onClick={() => setExpanded((prev) => ({ ...prev, [id]: !prev[id] }))}
                className="flex w-full items-start justify-between gap-4 px-5 py-4 text-left hover:bg-neutral-50/70 dark:hover:bg-[#141821] transition-colors"
              >
                <div className="flex items-start gap-3 min-w-0">
                  <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#e3e7ed] dark:border-[#232936] bg-[#f5f6f8] dark:bg-[#0a0c10] text-neutral-700 dark:text-[#c7d0e0]">
                    <Icon className="h-4 w-4" />
                  </div>
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h4 className="font-display text-sm font-semibold text-neutral-900 dark:text-white">
                        {item.provider.name}
                      </h4>
                      <StatusIndicator status={item.status} tier={item.provider.tier} />
                      <span className="text-[11px] text-neutral-500 dark:text-[#7a869e]">
                        {item.provider.category}
                      </span>
                    </div>
                    <p className="text-xs text-neutral-600 dark:text-[#94a0b8] leading-relaxed">
                      {item.provider.description}
                    </p>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 pt-0.5 font-mono text-[11px] text-neutral-500 dark:text-[#7a869e]">
                      {item.credentialHint && (
                        <span>
                          Secret: {item.credentialHint}
                          {item.credentialSource === 'env' ? ' (env)' : ''}
                        </span>
                      )}
                      {item.lastTestedAt && (
                        <span>Tested {new Date(item.lastTestedAt).toLocaleString()}</span>
                      )}
                      {item.lastSyncAt && (
                        <span>Synced {new Date(item.lastSyncAt).toLocaleString()}</span>
                      )}
                    </div>
                  </div>
                </div>
                <span className="mt-1 shrink-0 text-neutral-400 dark:text-[#7a869e]">
                  {isOpen ? (
                    <ChevronDown className="h-4 w-4" />
                  ) : (
                    <ChevronRight className="h-4 w-4" />
                  )}
                </span>
              </button>

              {isOpen && (
                <div className="border-t border-[#e3e7ed] dark:border-[#1e2430] px-5 py-4 space-y-5">
                  {/* Persisted last error banner */}
                  {item.lastError && !feedback && (
                    <div className="flex items-start gap-2 rounded-md border border-red-500/35 bg-red-500/10 px-3 py-2 text-xs text-red-700 dark:text-red-300">
                      <XCircle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                      <span>{item.lastError}</span>
                    </div>
                  )}

                  {/* Inline action feedback */}
                  {feedback && (
                    <div
                      role="status"
                      className={`flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs ${
                        feedback.ok
                          ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                          : 'border-red-500/35 bg-red-500/10 text-red-700 dark:text-red-300'
                      }`}
                    >
                      <span className="flex items-start gap-2">
                        {feedback.ok ? (
                          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                        ) : (
                          <XCircle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                        )}
                        <span>{feedback.message}</span>
                      </span>
                      {feedback.investigationId && onOpenInvestigation && (
                        <button
                          type="button"
                          onClick={() => onOpenInvestigation(feedback.investigationId!)}
                          className="inline-flex items-center gap-1 font-medium underline underline-offset-2"
                        >
                          Open investigation
                          <ExternalLink className="h-3 w-3" />
                        </button>
                      )}
                    </div>
                  )}

                  {/* Provider-specific config fields (GitHub / Slack) */}
                  {id !== 'http-ingest' && (
                    <div className="space-y-4">
                      <div className="flex items-center justify-between gap-3">
                        <span className="text-xs font-semibold text-neutral-900 dark:text-[#e6eaf2]">
                          Configuration
                        </span>
                        <label className="inline-flex items-center gap-2 text-xs text-neutral-600 dark:text-[#94a0b8] cursor-pointer">
                          <input
                            type="checkbox"
                            checked={enabled}
                            onChange={(e) =>
                              setDraftEnabled((prev) => ({ ...prev, [id]: e.target.checked }))
                            }
                            className="rounded border-[#cfd6e1] dark:border-[#2f3747]"
                          />
                          Enabled
                        </label>
                      </div>

                      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                        {item.provider.configFields.map((field) => {
                          // Only show fields matching active Slack auth mode
                          if (id === 'slack') {
                            if (field.key === 'webhookUrl' && slackMode !== 'webhook') return null;
                            if (
                              (field.key === 'botToken' || field.key === 'channelId') &&
                              slackMode !== 'bot'
                            ) {
                              return null;
                            }
                          }

                          const value = field.secret
                            ? secrets[field.key] ?? ''
                            : cfg[field.key] ?? '';

                          return (
                            <div
                              key={field.key}
                              className={
                                field.key === 'webhookUrl' || field.key === 'repo'
                                  ? 'space-y-1 md:col-span-2'
                                  : 'space-y-1'
                              }
                            >
                              <label
                                htmlFor={`${id}-${field.key}`}
                                className="flex items-center gap-1.5 text-xs font-medium text-neutral-800 dark:text-[#c7d0e0]"
                              >
                                {field.secret && (
                                  <Lock className="h-3 w-3 text-neutral-400 dark:text-[#7a869e]" />
                                )}
                                {field.label}
                                {field.required && <span className="text-red-500">*</span>}
                              </label>
                              {field.type === 'select' && field.options ? (
                                <select
                                  id={`${id}-${field.key}`}
                                  value={value || field.options[0].value}
                                  onChange={(e) =>
                                    setDraftConfig((prev) => ({
                                      ...prev,
                                      [id]: { ...(prev[id] ?? {}), [field.key]: e.target.value },
                                    }))
                                  }
                                  className="w-full rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#0a0c10] px-3 py-2 text-xs text-neutral-900 dark:text-[#e6eaf2] focus:border-blue-500 focus:outline-none"
                                >
                                  {field.options.map((opt) => (
                                    <option key={opt.value} value={opt.value}>
                                      {opt.label}
                                    </option>
                                  ))}
                                </select>
                              ) : (
                                <input
                                  id={`${id}-${field.key}`}
                                  type={field.type === 'password' ? 'password' : 'text'}
                                  autoComplete="off"
                                  spellCheck={false}
                                  placeholder={
                                    field.secret && item.credentialHint
                                      ? `Saved (${item.credentialHint}) — leave blank to keep`
                                      : field.placeholder
                                  }
                                  value={value}
                                  onChange={(e) => {
                                    const nextVal = e.target.value;
                                    if (field.secret) {
                                      setDraftSecrets((prev) => ({
                                        ...prev,
                                        [id]: { ...(prev[id] ?? {}), [field.key]: nextVal },
                                      }));
                                    } else {
                                      setDraftConfig((prev) => ({
                                        ...prev,
                                        [id]: { ...(prev[id] ?? {}), [field.key]: nextVal },
                                      }));
                                    }
                                  }}
                                  className="w-full rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#0a0c10] px-3 py-2 font-mono text-xs text-neutral-900 dark:text-[#e6eaf2] placeholder:font-sans placeholder:text-neutral-400 dark:placeholder:text-[#5c677d] focus:border-blue-500 focus:outline-none"
                                />
                              )}
                              {field.helpText && (
                                <p className="text-[11px] text-neutral-500 dark:text-[#7a869e]">
                                  {field.helpText}
                                </p>
                              )}
                            </div>
                          );
                        })}
                      </div>

                      {id === 'github' && (
                        <div className="rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f5f6f8] dark:bg-[#0a0c10] px-3 py-2 flex flex-wrap items-center justify-between gap-2">
                          <div className="min-w-0">
                            <p className="text-[11px] font-medium text-neutral-700 dark:text-[#c7d0e0]">
                              Optional GitHub webhook listener (HMAC-SHA256 verified)
                            </p>
                            <p className="font-mono text-[11px] text-neutral-500 dark:text-[#8693ab] truncate">
                              POST {githubWebhookEndpoint}
                            </p>
                          </div>
                          <button
                            type="button"
                            onClick={() => void handleCopy(githubWebhookEndpoint, 'Webhook URL')}
                            className="inline-flex items-center gap-1 rounded border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-2 py-1 text-[11px] font-medium text-neutral-700 dark:text-[#c7d0e0] hover:border-blue-500"
                          >
                            <Copy className="h-3 w-3" />
                            Copy URL
                          </button>
                        </div>
                      )}
                    </div>
                  )}

                  {/* HTTP Log Ingestion API key management & curl example */}
                  {id === 'http-ingest' && (
                    <div className="space-y-4">
                      <div className="rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f5f6f8] dark:bg-[#0a0c10] px-3 py-2.5 flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0">
                          <p className="text-[11px] font-medium text-neutral-700 dark:text-[#c7d0e0]">
                            Ingestion endpoint (Bearer token auth · SHA-256 deduplicated)
                          </p>
                          <p className="font-mono text-[11px] text-blue-700 dark:text-blue-400 truncate">
                            POST {ingestEndpoint}
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() => void handleCopy(ingestEndpoint, 'Ingestion endpoint')}
                          className="inline-flex items-center gap-1 rounded border border-[#cfd6e1] dark:border-[#2f3747] bg-white dark:bg-[#161a23] px-2 py-1 text-[11px] font-medium text-neutral-700 dark:text-[#c7d0e0] hover:border-blue-500"
                        >
                          <Copy className="h-3 w-3" />
                          Copy URL
                        </button>
                      </div>

                      {/* One-time revealed key banner */}
                      {revealedKey && (
                        <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3 space-y-2">
                          <div className="flex items-center justify-between gap-2">
                            <p className="text-xs font-semibold text-emerald-800 dark:text-emerald-300 flex items-center gap-1.5">
                              <KeyRound className="h-3.5 w-3.5" />
                              Copy your new API key ({revealedKey.name})
                            </p>
                            <button
                              type="button"
                              onClick={() => setRevealedKey(null)}
                              className="text-[11px] text-emerald-700 dark:text-emerald-300 underline"
                            >
                              Dismiss
                            </button>
                          </div>
                          <div className="flex items-center gap-2">
                            <code className="flex-1 overflow-x-auto rounded border border-emerald-500/30 bg-white/80 dark:bg-[#0a0c10] px-2.5 py-1.5 font-mono text-[11px] text-neutral-900 dark:text-emerald-200 select-all">
                              {revealedKey.rawKey}
                            </code>
                            <button
                              type="button"
                              onClick={() => void handleCopy(revealedKey.rawKey, 'API key')}
                              className="inline-flex shrink-0 items-center gap-1 rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
                            >
                              <Copy className="h-3.5 w-3.5" />
                              Copy
                            </button>
                          </div>
                          <p className="text-[11px] text-emerald-800/80 dark:text-emerald-300/80">
                            Stored strictly as a SHA-256 hash. It cannot be viewed again after you
                            dismiss this banner.
                          </p>
                        </div>
                      )}

                      {/* Create new API key */}
                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          type="text"
                          value={newKeyName}
                          onChange={(e) => setNewKeyName(e.target.value)}
                          placeholder="Key label (e.g., prod-fluent-bit or github-ci)"
                          maxLength={80}
                          className="flex-1 min-w-[220px] rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#0a0c10] px-3 py-2 text-xs text-neutral-900 dark:text-[#e6eaf2] placeholder:text-neutral-400 dark:placeholder:text-[#5c677d] focus:border-blue-500 focus:outline-none"
                        />
                        <button
                          type="button"
                          disabled={creatingKey || !newKeyName.trim()}
                          onClick={() => void handleCreateIngestKey()}
                          className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50"
                        >
                          <KeyRound className="h-3.5 w-3.5" />
                          {creatingKey ? 'Generating...' : 'Generate API key'}
                        </button>
                      </div>

                      {/* Keys table */}
                      {overview.ingestKeys.length > 0 && (
                        <div className="overflow-x-auto rounded-md border border-[#e3e7ed] dark:border-[#1e2430]">
                          <table className="w-full text-left text-xs">
                            <thead className="bg-[#f5f6f8] dark:bg-[#0a0c10] text-[11px] uppercase tracking-wider text-neutral-500 dark:text-[#7a869e]">
                              <tr>
                                <th className="px-3 py-2 font-medium">Name</th>
                                <th className="px-3 py-2 font-medium">Prefix</th>
                                <th className="px-3 py-2 font-medium">Last used</th>
                                <th className="px-3 py-2 font-medium">Status</th>
                                <th className="px-3 py-2 font-medium text-right">Action</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
                              {overview.ingestKeys.map((k) => (
                                <tr key={k.id}>
                                  <td className="px-3 py-2 font-medium text-neutral-900 dark:text-[#e6eaf2]">
                                    {k.name}
                                  </td>
                                  <td className="px-3 py-2 font-mono text-[11px] text-neutral-600 dark:text-[#94a0b8]">
                                    {k.keyPrefix}••••
                                  </td>
                                  <td className="px-3 py-2 font-mono text-[11px] text-neutral-500 dark:text-[#8693ab]">
                                    {k.lastUsedAt
                                      ? new Date(k.lastUsedAt).toLocaleString()
                                      : 'Never'}
                                  </td>
                                  <td className="px-3 py-2">
                                    {k.revokedAt ? (
                                      <span className="text-[11px] text-red-600 dark:text-red-400">
                                        Revoked
                                      </span>
                                    ) : (
                                      <span className="text-[11px] text-emerald-600 dark:text-emerald-400">
                                        Active
                                      </span>
                                    )}
                                  </td>
                                  <td className="px-3 py-2 text-right">
                                    {!k.revokedAt && (
                                      <button
                                        type="button"
                                        disabled={revokingKeyId === k.id}
                                        onClick={() => void handleRevokeKey(k.id)}
                                        className="text-[11px] font-medium text-red-600 dark:text-red-400 hover:underline disabled:opacity-50"
                                      >
                                        {revokingKeyId === k.id ? 'Revoking...' : 'Revoke'}
                                      </button>
                                    )}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}

                      {/* Copyable curl example */}
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between">
                          <span className="text-[11px] font-medium text-neutral-700 dark:text-[#c7d0e0]">
                            Quick start (curl / Vector / Fluent Bit)
                          </span>
                          <button
                            type="button"
                            onClick={() => void handleCopy(curlExample, 'cURL command')}
                            className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-600 dark:text-blue-400 hover:underline"
                          >
                            <Copy className="h-3 w-3" />
                            Copy snippet
                          </button>
                        </div>
                        <pre className="overflow-x-auto rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f5f6f8] dark:bg-[#0a0c10] p-3 font-mono text-[11px] leading-relaxed text-neutral-800 dark:text-[#c7d0e0]">
                          {curlExample}
                        </pre>
                      </div>
                    </div>
                  )}

                  {/* Permissions */}
                  <div className="border-t border-[#e3e7ed] dark:border-[#1e2430] pt-4 space-y-1">
                    <p className="text-xs font-semibold text-neutral-900 dark:text-[#e6eaf2]">
                      Workspace permissions
                    </p>
                    <div className="divide-y divide-[#e3e7ed] dark:divide-[#1e2430]">
                      {item.provider.permissions.map((perm) => (
                        <PermissionSwitch
                          key={perm.key}
                          checked={Boolean(perms[perm.key])}
                          label={perm.label}
                          description={perm.description}
                          onToggle={() =>
                            setDraftPerms((prev) => ({
                              ...prev,
                              [id]: {
                                ...(prev[id] ?? {}),
                                [perm.key]: !prev[id]?.[perm.key],
                              },
                            }))
                          }
                        />
                      ))}
                    </div>
                  </div>

                  {/* Actions */}
                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#e3e7ed] dark:border-[#1e2430] pt-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        disabled={Boolean(isBusy)}
                        onClick={() => void handleSave(id)}
                        className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50"
                      >
                        {isBusy === 'save' ? 'Saving...' : 'Save configuration'}
                      </button>

                      {id !== 'http-ingest' && (
                        <button
                          type="button"
                          disabled={Boolean(isBusy)}
                          onClick={() => void handleTest(id, false)}
                          className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] hover:border-blue-500 disabled:opacity-50"
                        >
                          <RefreshCw
                            className={`h-3.5 w-3.5 ${isBusy === 'test' ? 'animate-spin' : ''}`}
                          />
                          {isBusy === 'test' ? 'Testing...' : 'Test connection'}
                        </button>
                      )}

                      {id === 'github' && item.configured && (
                        <button
                          type="button"
                          disabled={Boolean(isBusy) || !perms.syncWorkflowLogs}
                          onClick={() => void handleGithubSync()}
                          className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] hover:border-blue-500 disabled:opacity-50"
                        >
                          <RefreshCw
                            className={`h-3.5 w-3.5 ${isBusy === 'sync' ? 'animate-spin' : ''}`}
                          />
                          {isBusy === 'sync' ? 'Syncing...' : 'Sync failed runs'}
                        </button>
                      )}

                      {id === 'slack' && item.configured && (
                        <button
                          type="button"
                          disabled={Boolean(isBusy)}
                          onClick={() => void handleTest('slack', true)}
                          className="inline-flex items-center gap-1.5 rounded-md border border-[#cfd6e1] dark:border-[#2f3747] bg-[#f9fafb] dark:bg-[#161a23] px-3 py-1.5 text-xs font-medium text-neutral-800 dark:text-[#e6eaf2] hover:border-blue-500 disabled:opacity-50"
                        >
                          <Send className="h-3.5 w-3.5" />
                          {isBusy === 'send-test' ? 'Sending...' : 'Send test alert'}
                        </button>
                      )}
                    </div>

                    {id !== 'http-ingest' && (item.updatedAt || item.credentialSource === 'stored') && (
                      <button
                        type="button"
                        disabled={Boolean(isBusy)}
                        onClick={() => void handleDisconnect(item)}
                        className="inline-flex items-center gap-1.5 rounded-md border border-red-500/35 px-3 py-1.5 text-xs font-medium text-red-600 dark:text-red-400 hover:bg-red-500/10 disabled:opacity-50"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        Disconnect &amp; delete credentials
                      </button>
                    )}
                  </div>
                </div>
              )}
            </section>
          );
        })}
      </div>

      {/* Planned Infrastructure Adapters (honest roadmap — no fake connect buttons) */}
      <SectionCard
        title="Planned infrastructure adapters"
        subtitle="Registered modular adapter contracts. These are not connected in this deployment yet."
      >
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          {plannedIntegrations.map((item) => {
            const Icon = PROVIDER_ICONS[item.provider.id];
            return (
              <div
                key={item.provider.id}
                className="rounded-md border border-[#e3e7ed] dark:border-[#1e2430] bg-[#f5f6f8] dark:bg-[#0a0c10] p-3.5 space-y-2.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <Icon className="h-4 w-4 shrink-0 text-neutral-500 dark:text-[#8693ab]" />
                    <span className="font-display text-xs font-semibold text-neutral-900 dark:text-[#e6eaf2] truncate">
                      {item.provider.name}
                    </span>
                  </div>
                  <StatusIndicator status="not_configured" tier="planned" />
                </div>
                <p className="text-[11px] leading-relaxed text-neutral-600 dark:text-[#94a0b8]">
                  {item.provider.description}
                </p>
                <p className="font-mono text-[10px] leading-relaxed text-neutral-500 dark:text-[#7a869e] border-t border-[#e3e7ed] dark:border-[#1e2430] pt-2">
                  {item.provider.requiredEnvNote}
                </p>
              </div>
            );
          })}
        </div>
      </SectionCard>
    </div>
  );
}
