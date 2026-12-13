import crypto from 'node:crypto';
import { Router, type Request, type Response } from 'express';
import {
  type AuthService,
  SESSION_TTL_MS,
  extractPresentedToken,
  hashPasscodeScrypt,
  isDirectLoopback,
  safeStringEqual,
} from '../core/auth.js';
import { strictLimiter } from '../core/middleware.js';
import type { AegisEngine } from '../engine.js';

export function createAuthRouter(engine: AegisEngine, auth: AuthService): Router {
  const router = Router();

  router.get('/api/auth/status', (req: Request, res: Response) => {
    const envPasscodeSet = Boolean(process.env.AEGIS_ADMIN_PASSCODE?.trim());
    const storedAuth = engine.storage.getAdminAuth();
    const configured = envPasscodeSet || storedAuth !== null;
    const loopback = isDirectLoopback(req);
    const authenticated = auth.isTokenValid(extractPresentedToken(req));
    res.json({
      configured,
      needs_bootstrap: !configured,
      auth_mode: envPasscodeSet ? 'env_passcode' : storedAuth ? 'scrypt_db' : 'first_run_unclaimed',
      is_loopback: loopback,
      authenticated,
    });
  });

  router.get('/api/auth/token', (req: Request, res: Response) => {
    const allowRemote = process.env.AEGIS_ALLOW_REMOTE_TOKEN === '1';
    if (!allowRemote && !isDirectLoopback(req)) {
      res.status(403).json({
        error: 'Direct token retrieval is restricted to loopback (127.0.0.1 / ::1). Authenticate via POST /api/auth/login or /api/auth/bootstrap.',
      });
      return;
    }
    res.json({ token: engine.authToken });
  });

  router.post('/api/auth/bootstrap', strictLimiter, (req: Request, res: Response) => {
    if (process.env.AEGIS_ADMIN_PASSCODE?.trim()) {
      res.status(409).json({
        error: 'Admin passcode is managed via AEGIS_ADMIN_PASSCODE environment configuration.',
      });
      return;
    }
    const passcode = String(req.body?.passcode || '');
    if (passcode.length < 8 || passcode.length > 128) {
      res.status(400).json({ error: 'Choose an admin passcode between 8 and 128 characters.' });
      return;
    }
    const saltHex = crypto.randomBytes(16).toString('hex');
    const hashHex = hashPasscodeScrypt(passcode, saltHex);
    const claimed = engine.storage.claimAdminAuthIfEmpty(saltHex, hashHex);
    if (!claimed) {
      res.status(409).json({ error: 'Admin account has already been claimed. Use /api/auth/login.' });
      return;
    }
    const sessionToken = auth.issueSessionToken();
    res.status(201).json({
      status: 'claimed',
      token: sessionToken,
      expires_in_seconds: Math.floor(SESSION_TTL_MS / 1000),
    });
  });

  router.post('/api/auth/login', strictLimiter, (req: Request, res: Response) => {
    const passcode = String(req.body?.passcode || '');
    if (!passcode) {
      res.status(400).json({ error: 'Passcode is required.' });
      return;
    }

    const envPass = process.env.AEGIS_ADMIN_PASSCODE?.trim();
    if (envPass) {
      if (!safeStringEqual(passcode, envPass)) {
        res.status(401).json({ error: 'Invalid admin passcode.' });
        return;
      }
      const token = auth.issueSessionToken();
      res.json({ status: 'authenticated', token, expires_in_seconds: Math.floor(SESSION_TTL_MS / 1000) });
      return;
    }

    const stored = engine.storage.getAdminAuth();
    if (!stored) {
      res.status(409).json({
        error: 'No admin passcode configured yet. Claim first-run setup via POST /api/auth/bootstrap.',
      });
      return;
    }

    const candidateHash = hashPasscodeScrypt(passcode, stored.salt_hex);
    if (!safeStringEqual(candidateHash, stored.hash_hex)) {
      res.status(401).json({ error: 'Invalid admin passcode.' });
      return;
    }

    const token = auth.issueSessionToken();
    res.json({ status: 'authenticated', token, expires_in_seconds: Math.floor(SESSION_TTL_MS / 1000) });
  });

  router.post('/api/auth/logout', (req: Request, res: Response) => {
    auth.revokeToken(extractPresentedToken(req));
    res.json({ status: 'logged_out' });
  });

  return router;
}
