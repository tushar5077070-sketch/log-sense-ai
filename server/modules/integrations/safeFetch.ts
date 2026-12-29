const ALLOWED_HOSTS: Record<'github' | 'slack-webhook' | 'slack-api', ReadonlySet<string>> = {
  github: new Set(['api.github.com']),
  'slack-webhook': new Set(['hooks.slack.com']),
  'slack-api': new Set(['slack.com']),
};

const DEFAULT_TIMEOUT_MS = 10_000;

export function assertAllowedIntegrationUrl(
  rawUrl: string,
  target: 'github' | 'slack-webhook' | 'slack-api'
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid integration URL format.');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('Only HTTPS endpoints are permitted for external integrations.');
  }
  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_HOSTS[target].has(host)) {
    throw new Error(`Endpoint host "${host}" is not allowed for this integration.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Embedded credentials in integration URLs are not permitted.');
  }
  return parsed;
}

export async function safeIntegrationFetch(
  rawUrl: string,
  target: 'github' | 'slack-webhook' | 'slack-api',
  init: RequestInit & { timeoutMs?: number } = {}
): Promise<Response> {
  const safeUrl = assertAllowedIntegrationUrl(rawUrl, target);
  const timeoutMs = init.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(safeUrl.toString(), {
      ...init,
      redirect: 'error',
      signal: init.signal ? AbortSignal.any([init.signal, controller.signal]) : controller.signal,
    });
  } catch (err) {
    if (controller.signal.aborted) {
      throw new Error(`Connection timed out after ${Math.round(timeoutMs / 1000)}s.`);
    }
    throw new Error(
      err instanceof Error
        ? `Network error contacting ${safeUrl.hostname}: ${err.message}`
        : `Network error contacting ${safeUrl.hostname}.`
    );
  } finally {
    clearTimeout(timer);
  }
}
