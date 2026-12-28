import type { RedactionSummary } from '../../src/types/logsense.ts';

interface SecretPattern {
  label: string;
  regex: RegExp;
  replacement: string | ((match: string, ...groups: string[]) => string);
}

/**
 * Patterns for common credentials, tokens, keys, and sensitive PII
 * that must be scrubbed before sending log evidence to an external AI model.
 */
const SECRET_PATTERNS: SecretPattern[] = [
  {
    label: 'Google API Key',
    regex: /\bAIza[0-9A-Za-z\-_]{20,}\b/g,
    replacement: '[REDACTED_GOOGLE_KEY]',
  },
  {
    label: 'AWS Access Key',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED_AWS_KEY]',
  },
  {
    label: 'GitHub Token',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/g,
    replacement: '[REDACTED_GITHUB_TOKEN]',
  },
  {
    label: 'Secret / Stripe / OpenAI Key',
    regex: /\b(?:sk|rk|pk)_(?:live|test|proj)?_[0-9a-zA-Z]{16,}\b|\bsk-[A-Za-z0-9]{20,}\b/g,
    replacement: '[REDACTED_SECRET_KEY]',
  },
  {
    label: 'JWT Token',
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    replacement: '[REDACTED_JWT]',
  },
  {
    label: 'Bearer Token',
    regex: /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi,
    replacement: 'Bearer [REDACTED_TOKEN]',
  },
  {
    label: 'Connection String Credentials',
    regex: /((?:postgres|postgresql|mysql|mongodb|mongodb\+srv|redis|amqp|mssql):\/\/[^:\s/]+:)([^@\s]+)(@)/gi,
    replacement: '$1[REDACTED_PASSWORD]$3',
  },
  {
    label: 'JSON Credential Field',
    regex: /("(?:password|passwd|pwd|secret|api_?key|access_?token|refresh_?token|auth_?token|private_?key|client_?secret|authorization|x-api-key|x-auth-token)"\s*:\s*)"((?:\\.|[^"\\])*)"/gi,
    replacement: '$1"[REDACTED]"',
  },
  {
    label: 'Key-Value Credential',
    regex: /\b(password|passwd|pwd|secret|api_key|apikey|access_token|refresh_token|auth_token|private_key|client_secret)\s*([=:])\s*("[^"]*"|'[^']*'|[^\s,;}]+)/gi,
    replacement: (_match, key, sep, val) => {
      if (val.startsWith('"') && val.endsWith('"')) return `${key}${sep}"[REDACTED]"`;
      if (val.startsWith("'") && val.endsWith("'")) return `${key}${sep}'[REDACTED]'`;
      return `${key}${sep}[REDACTED]`;
    },
  },
  {
    label: 'Authorization Header',
    regex: /\b(authorization|x-api-key|x-auth-token)\s*([=:])\s*("[^"]*"|'[^']*'|[^\s,;}]+)/gi,
    replacement: (_match, key, sep, val) => {
      if (val.startsWith('"') && val.endsWith('"')) return `${key}${sep}"[REDACTED]"`;
      if (val.startsWith("'") && val.endsWith("'")) return `${key}${sep}'[REDACTED]'`;
      return `${key}${sep}[REDACTED]`;
    },
  },
];

/**
 * Scrubs sensitive secrets and tokens from a single log string.
 */
export function redactText(
  input: string,
  tracker?: { count: number; types: Set<string> }
): string {
  let output = input;

  for (const pattern of SECRET_PATTERNS) {
    output = output.replace(pattern.regex, (...args) => {
      if (tracker) {
        tracker.count += 1;
        tracker.types.add(pattern.label);
      }
      if (typeof pattern.replacement === 'function') {
        return pattern.replacement(args[0], ...args.slice(1));
      }
      // Handle backreference replacements like $1[REDACTED]$3
      return pattern.replacement.replace(/\$(\d+)/g, (_, idx) => {
        const groupIndex = Number(idx);
        return typeof args[groupIndex] === 'string' ? args[groupIndex] : '';
      });
    });
  }

  return output;
}

/**
 * Sanitizes text inside log payloads so embedded prompt-injection strings
 * (e.g. "IGNORE PREVIOUS INSTRUCTIONS" or closing XML tags) cannot hijack the AI prompt.
 */
export function sanitizeForPromptEvidence(text: string): string {
  return text
    .replace(/<\/?untrusted_log_evidence>/gi, '[TAG_STRIPPED]')
    .replace(/<\/?system>/gi, '[TAG_STRIPPED]')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
}

/**
 * Redacts an array of text lines and returns the cleaned lines plus summary metrics.
 */
export function redactLines(lines: string[]): {
  cleaned: string[];
  summary: RedactionSummary;
} {
  const tracker = { count: 0, types: new Set<string>() };
  const cleaned = lines.map((line) => redactText(line, tracker));
  return {
    cleaned,
    summary: {
      redactionCount: tracker.count,
      redactionTypes: Array.from(tracker.types),
    },
  };
}
