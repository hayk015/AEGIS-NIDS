import express, { type Request, type Response } from 'express';
import path from 'node:path';
import { AuthService } from './core/auth.js';
import { BASE_DIR, FRONTEND_DIR, INDEX_HTML, IS_SERVERLESS, PORT } from './core/config.js';
import { corsMiddleware, securityHeadersMiddleware, standardLimiter } from './core/middleware.js';
import { AegisEngine } from './engine.js';
import { createActionsRouter } from './routes/actions.routes.js';
import { createAuthRouter } from './routes/auth.routes.js';
import { createMlRouter } from './routes/ml.routes.js';
import { createTelemetryRouter } from './routes/telemetry.routes.js';
import { createXaiRouter } from './routes/xai.routes.js';

const SPA_ROUTES = [
  '/',
  '/index.html',
  '/soc-dashboard',
  '/host-monitor',
  '/system-monitor',
  '/threat-dossier',
  '/attack-simulation-lab',
  '/ml-explainability-hub',
  '/model-benchmarks',
  '/siem-settings',
];

export const engine = new AegisEngine(BASE_DIR);
const auth = new AuthService(engine.authToken);

export const app = express();
app.disable('x-powered-by');
if (IS_SERVERLESS) {
  app.set('trust proxy', 1);
}
app.use(express.json({ limit: '6mb' }));
app.use(securityHeadersMiddleware);
app.use(corsMiddleware);
app.use('/api', standardLimiter);

app.get(SPA_ROUTES, (req: Request, res: Response) => {
  const accept = String(req.headers.accept || '');
  if (req.path === '/' && accept.includes('application/json') && !accept.includes('text/html')) {
    res.json({
      name: 'AEGIS-NIDS v3 Production Hybrid Backend API',
      version: '3.1.0',
      status: 'online',
      uptime_seconds: engine.getUptimeSeconds(),
      capture_mode: engine.captureMode,
      dashboard_url: `http://localhost:${PORT}/`,
      endpoints: {
        'GET /health': 'Engine health, active model, real capture mode, SQLite row counts, drift PSI',
        'GET /metrics': 'Live trained NetFlow v3 / BigFlow-NIDS (2026) benchmark comparison metrics',
        'GET /api/benchmarks/protocol': 'Cross-day evaluation protocol, per-class recall & ablation study',
        'GET /alerts': 'Recent security incident alerts with TreeSHAP, CBR & MITRE tags',
        'GET /api/incidents': 'Aggregated incident groups with first/last-seen timeline',
        'POST /predict': 'Authenticated 3-layer hybrid intrusion scoring on flow feature dictionary',
        'POST /simulate': 'Authenticated attack burst & zero-day simulation',
        'GET /api/rules/tree': 'Extracted decision-tree & Suricata rules',
        'GET /api/drift/status': 'Live Population Stability Index (PSI) drift monitor',
        'GET /api/models/manifest': 'SHA-256 integrity manifest of model artifacts',
        'POST /api/evaluate/adversarial': 'Adversarial timing/padding perturbation evaluator',
      },
    });
    return;
  }
  res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
  res.sendFile(INDEX_HTML);
});

app.use(createAuthRouter(engine, auth));
app.use(createTelemetryRouter(engine, auth));
app.use(createMlRouter(engine, auth));
app.use(createXaiRouter(engine, auth));
app.use(createActionsRouter(engine, auth));

app.use(express.static(FRONTEND_DIR, { etag: false, maxAge: 0 }));
app.use('/results', express.static(path.join(BASE_DIR, 'results')));

app.use((req: Request, res: Response) => {
  res.status(404).json({ error: `Endpoint '${req.path}' not found.` });
});

export default app;
