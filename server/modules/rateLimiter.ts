import type { NextFunction, Request, Response } from 'express';
import type { SessionRequest } from './session.ts';

interface RateBucket {
  timestamps: number[];
}

export interface RateLimiterOptions {
  name: string;
  windowMs: number;
  maxRequests: number;
  maxKeys?: number;
  keyGenerator?: (req: Request) => string;
}

/**
 * Creates a bounded in-memory sliding-window rate limiter middleware.
 * Keys by verified session ID + socket address to limit both anonymous floods
 * and single-session abuse without relying on spoofable client headers.
 */
export function createRateLimiter(options: RateLimiterOptions) {
  const {
    name,
    windowMs,
    maxRequests,
    maxKeys = 10_000,
    keyGenerator = (req: Request) => {
      const sid = (req as SessionRequest).sessionId ?? 'anon';
      const ip = req.socket?.remoteAddress ?? 'unknown';
      return `${name}:${sid}:${ip}`;
    },
  } = options;

  const buckets = new Map<string, RateBucket>();

  // Periodic background sweep to reclaim expired buckets without keeping the process alive
  const cleanupTimer = setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [key, bucket] of buckets.entries()) {
      const fresh = bucket.timestamps.filter((ts) => ts > cutoff);
      if (fresh.length === 0) {
        buckets.delete(key);
      } else {
        bucket.timestamps = fresh;
      }
    }
  }, Math.max(30_000, windowMs));
  if (typeof cleanupTimer.unref === 'function') {
    cleanupTimer.unref();
  }

  return function rateLimitMiddleware(
    req: Request,
    res: Response,
    next: NextFunction
  ): void {
    const now = Date.now();
    const cutoff = now - windowMs;
    const key = keyGenerator(req);

    let bucket = buckets.get(key);
    if (!bucket) {
      if (buckets.size >= maxKeys) {
        // Evict oldest entry to guarantee bounded memory usage
        const firstKey = buckets.keys().next().value;
        if (firstKey !== undefined) buckets.delete(firstKey);
      }
      bucket = { timestamps: [] };
      buckets.set(key, bucket);
    }

    // Prune timestamps outside the sliding window
    bucket.timestamps = bucket.timestamps.filter((ts) => ts > cutoff);

    const remaining = Math.max(0, maxRequests - bucket.timestamps.length);
    const resetSeconds = Math.ceil(windowMs / 1000);
    res.setHeader('RateLimit-Limit', String(maxRequests));
    res.setHeader('RateLimit-Remaining', String(Math.max(0, remaining - 1)));
    res.setHeader('RateLimit-Reset', String(resetSeconds));

    if (bucket.timestamps.length >= maxRequests) {
      const oldest = bucket.timestamps[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.setHeader('RateLimit-Remaining', '0');
      res.status(429).json({
        error: `Too many requests. Please wait ${retryAfterSec} second(s) before trying again.`,
      });
      return;
    }

    bucket.timestamps.push(now);
    next();
  };
}
