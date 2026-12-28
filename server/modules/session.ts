import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

const COOKIE_NAME = 'logsense_sid';
const COOKIE_MAX_AGE_SECONDS = 60 * 60 * 24 * 30; // 30 days
const SESSION_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Read signing secret from environment with an ephemeral CSPRNG fallback in memory.
const EPHEMERAL_SECRET = crypto.randomBytes(32);

function getSigningKey(): Buffer {
  const envSecret = process.env.SESSION_SECRET?.trim();
  if (envSecret && envSecret.length >= 16) {
    return crypto.createHash('sha256').update(envSecret).digest();
  }
  return EPHEMERAL_SECRET;
}

function signSessionId(sessionId: string): string {
  const sig = crypto
    .createHmac('sha256', getSigningKey())
    .update(sessionId)
    .digest('base64url');
  return `${sessionId}.${sig}`;
}

function verifySignedToken(raw: string | undefined): string | null {
  if (!raw) return null;
  const dotIdx = raw.indexOf('.');
  if (dotIdx === -1) return null;
  const sessionId = raw.slice(0, dotIdx);
  const providedSig = raw.slice(dotIdx + 1);
  if (!SESSION_ID_RE.test(sessionId) || !providedSig) return null;

  const expectedSig = crypto
    .createHmac('sha256', getSigningKey())
    .update(sessionId)
    .digest('base64url');

  const a = Buffer.from(providedSig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length) return null;
  if (!crypto.timingSafeEqual(a, b)) return null;
  return sessionId;
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const value = part.slice(eqIdx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(value);
    } catch {
      out[key] = value;
    }
  }
  return out;
}

function isHttpsRequest(req: Request): boolean {
  if (req.secure) return true;
  const xfProto = req.headers['x-forwarded-proto'];
  if (typeof xfProto === 'string') {
    return xfProto.split(',')[0].trim().toLowerCase() === 'https';
  }
  return false;
}

function setSessionCookie(req: Request, res: Response, sessionId: string): void {
  const token = signSessionId(sessionId);
  const parts = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${COOKIE_MAX_AGE_SECONDS}`,
  ];
  if (isHttpsRequest(req)) {
    // Required for third-party / iframe preview contexts on HTTPS
    parts.push('SameSite=None', 'Secure', 'Partitioned');
  } else {
    // Allows local plain-HTTP development and automated loopback tests
    parts.push('SameSite=Lax');
  }
  res.append('Set-Cookie', parts.join('; '));
}

export interface SessionRequest extends Request {
  sessionId?: string;
}

/**
 * Ensures every visitor/browser session receives an isolated, HMAC-signed HttpOnly
 * session identifier used to scope investigations and chat history per session.
 */
export function sessionMiddleware(
  req: SessionRequest,
  res: Response,
  next: NextFunction
): void {
  const cookies = parseCookies(req.headers.cookie);
  const verified = verifySignedToken(cookies[COOKIE_NAME]);
  if (verified) {
    req.sessionId = verified;
    next();
    return;
  }

  const freshId = crypto.randomUUID();
  req.sessionId = freshId;
  setSessionCookie(req, res, freshId);
  next();
}

/**
 * Validates same-origin requests on cookie-authenticated state-changing endpoints
 * to prevent cross-site request forgery.
 */
export function csrfOriginCheck(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    next();
    return;
  }

  const forwardedHost = req.headers['x-forwarded-host'];
  const rawHost =
    typeof forwardedHost === 'string' && forwardedHost.trim()
      ? forwardedHost.split(',')[0].trim()
      : req.headers.host ?? '';
  const expectedHost = rawHost.toLowerCase();

  // Block explicit cross-site browser requests regardless of Origin presence
  const secFetchSite = req.headers['sec-fetch-site'];
  if (typeof secFetchSite === 'string' && secFetchSite.toLowerCase() === 'cross-site') {
    res.status(403).json({ error: 'Cross-site state-changing request rejected.' });
    return;
  }

  const origin = req.headers.origin;
  if (origin) {
    let originHost = '';
    try {
      originHost = new URL(origin).host.toLowerCase();
    } catch {
      res.status(403).json({ error: 'Invalid request origin.' });
      return;
    }
    if (expectedHost && originHost !== expectedHost) {
      res.status(403).json({ error: 'Cross-origin state-changing request rejected.' });
      return;
    }
    next();
    return;
  }

  // When Origin is omitted, verify Referer host if provided
  const referer = req.headers.referer;
  if (referer && expectedHost) {
    try {
      const refHost = new URL(referer).host.toLowerCase();
      if (refHost !== expectedHost) {
        res.status(403).json({ error: 'Cross-origin state-changing request rejected.' });
        return;
      }
    } catch {
      res.status(403).json({ error: 'Invalid request referer.' });
      return;
    }
  }

  next();
}

export function getRequestSessionId(req: Request): string {
  const sid = (req as SessionRequest).sessionId;
  if (!sid) {
    throw new Error('Session middleware not initialized.');
  }
  return sid;
}

/**
 * Returns the organisation/workspace isolation scope bound strictly to the
 * verified session (never reads spoofable client headers).
 */
export function getRequestOrgId(req: Request): string {
  return getRequestSessionId(req);
}
