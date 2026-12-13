import type { NextFunction, Request, Response } from 'express';
import { IS_SERVERLESS } from './config.js';

const configuredOrigins = String(process.env.AEGIS_ALLOWED_ORIGINS || '')
  .split(',')
  .map((o) => o.trim().replace(/\/+$/, ''))
  .filter(Boolean);

function matchesConfiguredOrigin(origin: string, pattern: string): boolean {
  if (origin === pattern) return true;
  if (!pattern.includes('*.')) return false;
  try {
    const oUrl = new URL(origin);
    const pUrl = new URL(pattern.replace('*.', 'wildcard-sub.'));
    if (oUrl.protocol !== pUrl.protocol || oUrl.port !== pUrl.port) return false;
    const suffix = pUrl.hostname.slice('wildcard-sub.'.length);
    return Boolean(suffix) && oUrl.hostname.endsWith(`.${suffix}`) && oUrl.hostname.length > suffix.length + 1;
  } catch {
    return false;
  }
}

export function isOriginAllowed(origin: string, req: Request): boolean {
  const cleanOrigin = origin.replace(/\/+$/, '');
  try {
    const parsed = new URL(cleanOrigin);
    if (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')
    ) {
      return true;
    }
  } catch {
    return false;
  }
  if (configuredOrigins.some((pat) => matchesConfiguredOrigin(cleanOrigin, pat))) {
    return true;
  }
  const host = String(req.headers.host || '').trim();
  if (host && (cleanOrigin === `http://${host}` || cleanOrigin === `https://${host}`)) {
    return true;
  }
  return false;
}

export function securityHeadersMiddleware(_req: Request, res: Response, next: NextFunction): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' https: http://localhost:* http://127.0.0.1:*; object-src 'none'; base-uri 'self'"
  );
  next();
}

export function corsMiddleware(req: Request, res: Response, next: NextFunction): void {
  const origin = req.headers.origin;
  res.setHeader('Vary', 'Origin');
  if (origin) {
    if (isOriginAllowed(origin, req)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-AEGIS-Token');
    } else if (req.method === 'OPTIONS') {
      res.status(403).json({ error: `CORS origin '${origin}' is not in the explicit allowlist.` });
      return;
    }
  }
  if (req.method === 'OPTIONS') {
    res.sendStatus(204);
    return;
  }
  next();
}

interface RateBucket {
  count: number;
  resetAt: number;
}
const rateBuckets = new Map<string, RateBucket>();

function getClientIp(req: Request): string {
  if (IS_SERVERLESS) {
    const xff = String(req.headers['x-forwarded-for'] || '').trim();
    const firstHop = xff ? xff.split(',')[0].trim() : '';
    const realIp = String(req.headers['x-real-ip'] || '').trim();
    const candidate = req.ip || firstHop || realIp || req.socket?.remoteAddress || 'unknown';
    return String(candidate).replace(/^::ffff:/, '');
  }
  const raw = req.socket?.remoteAddress || req.ip || 'unknown';
  return String(raw).replace(/^::ffff:/, '');
}

export function createRateLimiter(bucketName: string, maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    const key = `${bucketName}:${getClientIp(req)}`;
    let entry = rateBuckets.get(key);
    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      rateBuckets.set(key, entry);
    }
    entry.count += 1;

    const remaining = Math.max(0, maxRequests - entry.count);
    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(remaining));
    res.setHeader('X-RateLimit-Reset', String(Math.ceil(entry.resetAt / 1000)));

    if (entry.count > maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: 'Too many requests. Please slow down and retry shortly.',
        retry_after_seconds: retryAfterSec,
      });
      return;
    }

    if (rateBuckets.size > 4000) {
      for (const [k, v] of rateBuckets.entries()) {
        if (now >= v.resetAt) rateBuckets.delete(k);
      }
    }
    next();
  };
}

export const standardLimiter = createRateLimiter('api', 300, 60_000);
export const strictLimiter = createRateLimiter('strict', 40, 60_000);
