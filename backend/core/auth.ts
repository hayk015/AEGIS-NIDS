import crypto from 'node:crypto';
import type { Request, Response } from 'express';

export const SESSION_TTL_MS = 8 * 60 * 60 * 1000;

export function safeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf-8');
  const bufB = Buffer.from(b, 'utf-8');
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function hashPasscodeScrypt(passcode: string, saltHex: string): string {
  return crypto.scryptSync(passcode, Buffer.from(saltHex, 'hex'), 64).toString('hex');
}

export function isDirectLoopback(req: Request): boolean {
  const remote = String(req.socket?.remoteAddress || '').trim();
  const isLoopAddr = remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1';
  if (!isLoopAddr) return false;
  const xff = String(req.headers['x-forwarded-for'] || '').trim();
  if (xff) {
    const firstHop = xff.split(',')[0].trim().replace(/^::ffff:/, '');
    if (firstHop !== '127.0.0.1' && firstHop !== '::1') return false;
  }
  return true;
}

export function extractPresentedToken(req: Request): string {
  const authHeader = String(req.headers.authorization || '').trim();
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  const legacyHeader = req.headers['x-aegis-token'];
  if (typeof legacyHeader === 'string' && legacyHeader.trim()) {
    return legacyHeader.trim();
  }
  return '';
}

export class AuthService {
  private activeSessions = new Map<string, { expiresAt: number }>();
  private revokedTokens = new Set<string>();
  private staticToken: string;

  constructor(staticToken: string) {
    this.staticToken = staticToken;
  }

  private getSessionSigningKey(): string {
    return (
      process.env.AEGIS_API_TOKEN?.trim() ||
      process.env.AEGIS_ADMIN_PASSCODE?.trim() ||
      this.staticToken
    );
  }

  public issueSessionToken(): string {
    const now = Date.now();
    const exp = now + SESSION_TTL_MS;
    const nonce = crypto.randomBytes(16).toString('hex');
    const payload = `v3.${exp}.${nonce}`;
    const sig = crypto.createHmac('sha256', this.getSessionSigningKey()).update(payload).digest('hex');
    const token = `${payload}.${sig}`;
    for (const [k, v] of this.activeSessions.entries()) {
      if (v.expiresAt <= now) this.activeSessions.delete(k);
    }
    if (this.activeSessions.size >= 64) {
      const oldest = this.activeSessions.keys().next().value;
      if (oldest) this.activeSessions.delete(oldest);
    }
    this.activeSessions.set(token, { expiresAt: exp });
    return token;
  }

  public revokeToken(token: string): void {
    if (!token) return;
    this.activeSessions.delete(token);
    if (this.revokedTokens.size > 512) this.revokedTokens.clear();
    this.revokedTokens.add(token);
  }

  public isTokenValid(presented: string): boolean {
    if (!presented || this.revokedTokens.has(presented)) return false;
    if (safeStringEqual(presented, this.staticToken)) return true;
    const now = Date.now();
    for (const [sessionToken, meta] of this.activeSessions.entries()) {
      if (meta.expiresAt <= now) {
        this.activeSessions.delete(sessionToken);
        continue;
      }
      if (safeStringEqual(presented, sessionToken)) {
        return true;
      }
    }
    const parts = presented.split('.');
    if (parts.length === 4 && parts[0] === 'v3') {
      const exp = Number(parts[1]);
      if (Number.isFinite(exp) && exp > now) {
        const expectedSig = crypto
          .createHmac('sha256', this.getSessionSigningKey())
          .update(`${parts[0]}.${parts[1]}.${parts[2]}`)
          .digest('hex');
        if (safeStringEqual(parts[3], expectedSig)) {
          return true;
        }
      }
    }
    return false;
  }

  public requireAuth(req: Request, res: Response): boolean {
    const presented = extractPresentedToken(req);
    if (!presented) {
      res.status(401).json({
        error: 'Unauthorized: valid Authorization Bearer or X-AEGIS-Token header required.',
      });
      return false;
    }
    if (!this.isTokenValid(presented)) {
      res.status(401).json({
        error: 'Unauthorized: invalid or expired authentication token.',
      });
      return false;
    }
    return true;
  }
}
