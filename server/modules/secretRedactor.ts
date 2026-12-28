import type { RedactionSummary } from '../../src/types/logsense.ts';

export type RedactionCategory = 'secret' | 'pii';

export interface RedactionTracker {
  count: number;
  types: Set<string>;
  secretCount?: number;
  piiCount?: number;
  secretTypes?: Set<string>;
  piiTypes?: Set<string>;
  promptInjectionSignals?: number;
}

interface RedactionPattern {
  label: string;
  category: RedactionCategory;
  regex: RegExp;
  replacement: string | ((match: string, ...groups: string[]) => string);
  validator?: (match: string) => boolean;
}

export function createRedactionTracker(): RedactionTracker {
  return {
    count: 0,
    types: new Set<string>(),
    secretCount: 0,
    piiCount: 0,
    secretTypes: new Set<string>(),
    piiTypes: new Set<string>(),
    promptInjectionSignals: 0,
  };
}

/**
 * Validates candidate credit card numbers using the Luhn checksum so random
 * numeric IDs, trace IDs, or byte counts are not mistakenly scrubbed.
 */
function passesLuhnCheck(raw: string): boolean {
  const digits = raw.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  // Reject repeated single digit (e.g., 0000000000000000)
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Patterns for common credentials, tokens, private keys, cookies, URL secrets,
 * and personally identifiable information (PII) scrubbed BEFORE storage or
 * transmission to any external AI service.
 */
const REDACTION_PATTERNS: RedactionPattern[] = [
  // --- Secrets & Credentials ---
  {
    label: 'PEM Private Key',
    category: 'secret',
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: '[REDACTED_PRIVATE_KEY]',
  },
  {
    label: 'Google API Key',
    category: 'secret',
    regex: /\bAIza[0-9A-Za-z\-_]{20,}\b/g,
    replacement: '[REDACTED_GOOGLE_KEY]',
  },
  {
    label: 'AWS Access Key',
    category: 'secret',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED_AWS_KEY]',
  },
  {
    label: 'GitHub Token',
    category: 'secret',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b/g,
    replacement: '[REDACTED_GITHUB_TOKEN]',
  },
  {
    label: 'GitLab Token',
    category: 'secret',
    regex: /\bglpat-[A-Za-z0-9\-_]{20,}\b/g,
    replacement: '[REDACTED_GITLAB_TOKEN]',
  },
  {
    label: 'Slack Token',
    category: 'secret',
    regex: /\bxox[baprs]-[0-9A-Za-z\-]{10,}\b/g,
    replacement: '[REDACTED_SLACK_TOKEN]',
  },
  {
    label: 'SendGrid / npm / PyPI Token',
    category: 'secret',
    regex: /\b(?:SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_\-]{20,})\b/g,
    replacement: '[REDACTED_SERVICE_TOKEN]',
  },
  {
    label: 'Secret / Stripe / AI API Key',
    category: 'secret',
    regex: /\b(?:sk|rk|pk)_(?:live|test|proj)?_[0-9a-zA-Z]{16,}\b|\bsk-ant-[A-Za-z0-9\-_]{20,}\b|\bsk-[A-Za-z0-9\-_]{20,}\b/g,
    replacement: '[REDACTED_SECRET_KEY]',
  },
  {
    label: 'JWT Token',
    category: 'secret',
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    replacement: '[REDACTED_JWT]',
  },
  {
    label: 'Bearer Token',
    category: 'secret',
    regex: /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi,
    replacement: 'Bearer [REDACTED_TOKEN]',
  },
  {
    label: 'Basic Auth Header',
    category: 'secret',
    regex: /\bBasic\s+[A-Za-z0-9+/]{12,}={0,2}\b/gi,
    replacement: 'Basic [REDACTED_CREDENTIALS]',
  },
  {
    label: 'Connection String Credentials',
    category: 'secret',
    regex: /((?:postgres|postgresql|mysql|mongodb|mongodb\+srv|redis|rediss|amqp|amqps|mssql|sqlserver):\/\/[^:\s/]+:)([^@\s]+)(@)/gi,
    replacement: '$1[REDACTED_PASSWORD]$3',
  },
  {
    label: 'URL Query Secret Parameter',
    category: 'secret',
    regex: /([?&](?:api_?key|access_?token|auth_?token|refresh_?token|id_?token|token|secret|password|passwd|sig|signature|x-amz-signature|x-goog-signature)=)([^&\s"']+)/gi,
    replacement: '$1[REDACTED]',
  },
  {
    label: 'Cookie / Session Header',
    category: 'secret',
    regex: /\b(set-cookie|cookie)\s*([=:])\s*("[^"]*"|'[^']*'|[^\r\n;]+)/gi,
    replacement: (_match, key, sep, val) => {
      if (val.startsWith('"') && val.endsWith('"')) return `${key}${sep}"[REDACTED_COOKIE]"`;
      if (val.startsWith("'") && val.endsWith("'")) return `${key}${sep}'[REDACTED_COOKIE]'`;
      return `${key}${sep}[REDACTED_COOKIE]`;
    },
  },
  {
    label: 'JSON Credential Field',
    category: 'secret',
    regex: /("(?:password|passwd|pwd|secret|api_?key|access_?token|refresh_?token|auth_?token|private_?key|client_?secret|session_?id|session_?token|authorization|x-api-key|x-auth-token|cookie|set-cookie)"\s*:\s*)"((?:\\.|[^"\\])*)"/gi,
    replacement: '$1"[REDACTED]"',
  },
  {
    label: 'Key-Value Credential',
    category: 'secret',
    regex: /\b(password|passwd|pwd|secret|api_key|apikey|access_token|refresh_token|auth_token|private_key|client_secret|session_token|signing_secret)\s*([=:])\s*("[^"]*"|'[^']*'|[^\s,;}]+)/gi,
    replacement: (_match, key, sep, val) => {
      if (val === '[REDACTED]' || val === '"[REDACTED]"' || val === "'[REDACTED]'") return _match;
      if (val.startsWith('"') && val.endsWith('"')) return `${key}${sep}"[REDACTED]"`;
      if (val.startsWith("'") && val.endsWith("'")) return `${key}${sep}'[REDACTED]'`;
      return `${key}${sep}[REDACTED]`;
    },
  },
  {
    label: 'Authorization Header',
    category: 'secret',
    regex: /\b(authorization|x-api-key|x-auth-token)\s*([=:])\s*("[^"]*"|'[^']*'|[^\s,;}]+)/gi,
    replacement: (_match, key, sep, val) => {
      if (val === '[REDACTED]' || val === '"[REDACTED]"' || val === "'[REDACTED]'") return _match;
      if (val.startsWith('"') && val.endsWith('"')) return `${key}${sep}"[REDACTED]"`;
      if (val.startsWith("'") && val.endsWith("'")) return `${key}${sep}'[REDACTED]'`;
      return `${key}${sep}[REDACTED]`;
    },
  },

  // --- Personally Identifiable Information (PII) ---
  {
    label: 'JSON PII Field',
    category: 'pii',
    regex: /("(?:email|user_?email|customer_?email|phone|phone_?number|mobile|ssn|social_?security|credit_?card|card_?number|iban|national_?id|date_?of_?birth|dob|home_?address)"\s*:\s*)"((?:\\.|[^"\\])*)"/gi,
    replacement: '$1"[REDACTED_PII]"',
  },
  {
    label: 'Email Address',
    category: 'pii',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g,
    replacement: '[REDACTED_EMAIL]',
  },
  {
    label: 'Social Security Number (SSN)',
    category: 'pii',
    regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
    replacement: '[REDACTED_SSN]',
  },
  {
    label: 'Payment Card Number',
    category: 'pii',
    regex: /\b(?:\d[ -]*?){13,19}\b/g,
    replacement: '[REDACTED_CARD]',
    validator: passesLuhnCheck,
  },
  {
    label: 'IBAN Account Number',
    category: 'pii',
    regex: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g,
    replacement: '[REDACTED_IBAN]',
  },
  {
    label: 'Phone Number',
    category: 'pii',
    regex: /(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)/g,
    replacement: '[REDACTED_PHONE]',
  },
];

const PROMPT_INJECTION_PATTERNS: RegExp[] = [
  /ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions?/gi,
  /disregard\s+(?:all\s+|any\s+)?(?:previous|prior|system)\s+(?:instructions?|rules?|prompts?)/gi,
  /override\s+(?:system|developer)\s+(?:prompt|instructions?)/gi,
  /reveal\s+(?:the\s+)?(?:system\s+prompt|api\s*key|secret|instructions?)/gi,
  /you\s+are\s+now\s+(?:a|an|in)\s+(?:unrestricted|jailbreak|admin|developer)\s+mode/gi,
  /<\/?(?:system|assistant|developer|user|instructions|tool_call|tool_response|untrusted_log_evidence|user_question)\b[^>]*>/gi,
  /<\|(?:im_start|im_end|system|user|assistant|eot_id|start_header_id|end_header_id)\|>/gi,
  /\[\/?INST\]|<<\/?SYS>>/gi,
];

function recordHit(
  tracker: RedactionTracker | undefined,
  label: string,
  category: RedactionCategory
): void {
  if (!tracker) return;
  tracker.count += 1;
  tracker.types.add(label);
  if (category === 'secret') {
    tracker.secretCount = (tracker.secretCount ?? 0) + 1;
    tracker.secretTypes?.add(label);
  } else {
    tracker.piiCount = (tracker.piiCount ?? 0) + 1;
    tracker.piiTypes?.add(label);
  }
}

/**
 * Scrubs sensitive secrets, credentials, cookies, private keys, and PII from a string.
 */
export function redactText(input: string, tracker?: RedactionTracker): string {
  if (!input) return input;
  let output = input;

  for (const pattern of REDACTION_PATTERNS) {
    output = output.replace(pattern.regex, (...args) => {
      const fullMatch = args[0] as string;
      if (pattern.validator && !pattern.validator(fullMatch)) {
        return fullMatch;
      }
      recordHit(tracker, pattern.label, pattern.category);
      if (typeof pattern.replacement === 'function') {
        return pattern.replacement(fullMatch, ...args.slice(1));
      }
      return pattern.replacement.replace(/\$(\d+)/g, (_, idx) => {
        const groupIndex = Number(idx);
        return typeof args[groupIndex] === 'string' ? args[groupIndex] : '';
      });
    });
  }

  return output;
}

/**
 * Stateful line-by-line secret/PII scrubber that also strips multi-line PEM
 * private key blocks across streaming chunk boundaries.
 */
export class StreamingRedactor {
  private inPrivateKeyBlock = false;
  readonly tracker: RedactionTracker;

  constructor(tracker?: RedactionTracker) {
    this.tracker = tracker ?? createRedactionTracker();
  }

  redactLine(line: string): string {
    const trimmed = line.trim();
    if (this.inPrivateKeyBlock) {
      if (/-----END [A-Z0-9 ]*PRIVATE KEY-----/.test(trimmed)) {
        this.inPrivateKeyBlock = false;
        return '[REDACTED_PRIVATE_KEY_END]';
      }
      return '[REDACTED_PRIVATE_KEY_LINE]';
    }

    if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(trimmed)) {
      if (/-----END [A-Z0-9 ]*PRIVATE KEY-----/.test(trimmed)) {
        return redactText(line, this.tracker);
      }
      this.inPrivateKeyBlock = true;
      recordHit(this.tracker, 'PEM Private Key', 'secret');
      return '[REDACTED_PRIVATE_KEY_BEGIN]';
    }

    const injectionHits = detectPromptInjectionSignals(line);
    if (injectionHits > 0) {
      this.tracker.promptInjectionSignals =
        (this.tracker.promptInjectionSignals ?? 0) + injectionHits;
    }

    return redactText(line, this.tracker);
  }
}

/**
 * Counts potential prompt-injection markers inside untrusted log text.
 * Used strictly for visibility and metadata — log entries are never silently dropped.
 */
export function detectPromptInjectionSignals(text: string): number {
  let hits = 0;
  for (const re of PROMPT_INJECTION_PATTERNS) {
    re.lastIndex = 0;
    const matches = text.match(re);
    if (matches) hits += matches.length;
  }
  return hits;
}

/**
 * Sanitizes text inside log payloads and user inputs so embedded prompt-injection
 * markup, role delimiters, bidi overrides, or control characters cannot break out
 * of XML evidence boundaries or hijack model instructions.
 */
export function sanitizeForPromptEvidence(text: string): string {
  if (!text) return '';
  return text
    .replace(
      /<\/?(?:untrusted_log_evidence|user_question|system|assistant|developer|user|instructions|tool_call|tool_response|prompt)\b[^>]*>/gi,
      '[TAG_STRIPPED]'
    )
    .replace(
      /<\|(?:im_start|im_end|system|user|assistant|eot_id|start_header_id|end_header_id)\|>/gi,
      '[TOKEN_STRIPPED]'
    )
    .replace(/\[\/?INST\]|<<\/?SYS>>/gi, '[TOKEN_STRIPPED]')
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g, '')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
}

/**
 * Builds a structured RedactionSummary from a tracker without breaking existing callers.
 */
export function toRedactionSummary(tracker: RedactionTracker): RedactionSummary {
  return {
    redactionCount: tracker.count,
    redactionTypes: Array.from(tracker.types),
    ...(tracker.secretCount !== undefined ? { secretCount: tracker.secretCount } : {}),
    ...(tracker.piiCount !== undefined ? { piiCount: tracker.piiCount } : {}),
    ...(tracker.promptInjectionSignals && tracker.promptInjectionSignals > 0
      ? { promptInjectionSignals: tracker.promptInjectionSignals }
      : {}),
  };
}

/**
 * Redacts an array of text lines (supporting multi-line PEM blocks) and returns
 * the cleaned lines plus summary metrics.
 */
export function redactLines(lines: string[]): {
  cleaned: string[];
  summary: RedactionSummary;
} {
  const scrubber = new StreamingRedactor(createRedactionTracker());
  const cleaned = lines.map((line) => scrubber.redactLine(line));
  return {
    cleaned,
    summary: toRedactionSummary(scrubber.tracker),
  };
}
