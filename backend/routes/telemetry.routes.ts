import { Router, type Request, type Response } from 'express';
import type { AuthService } from '../core/auth.js';
import type { AegisEngine } from '../engine.js';

export function createTelemetryRouter(engine: AegisEngine, auth: AuthService): Router {
  const router = Router();

  router.get('/health', (_req: Request, res: Response) => {
    const stats = engine.getStats();
    const drift = engine.driftMonitor.getStatus(stats.total_packets);
    res.json({
      status: 'healthy',
      serverless: engine.isServerless,
      active_model: engine.getActiveModelLabel(),
      active_model_key: engine.activeModel,
      trained_dataset: engine.trainedBundle.dataset_name,
      feature_count: engine.trainedBundle.features.length,
      capture_mode: engine.isServerless ? 'CLOUD_SERVERLESS' : engine.captureRunning ? engine.captureMode : 'IDLE',
      capture_detail: engine.captureDetail,
      flows_analyzed: stats.total_packets,
      attacks_detected: stats.attack_count,
      alerts_logged: stats.alert_count,
      incidents_grouped: stats.incident_count,
      layer1_rule_hits: stats.layer1_rule_hits,
      zero_day_anomalies: stats.zero_day_anomalies,
      active_firewall_rules: stats.active_firewall_rules,
      confidence_threshold: engine.settings.confidence_threshold,
      dry_run_mode: engine.settings.dry_run_mode,
      drift_status: drift.status,
      drift_psi: drift.psi_score,
      storage_backend: 'sqlite (node:sqlite WAL)',
      storage_rows: engine.storage.getRowCounts(),
      siem_delivery: engine.siemDeliveryStats,
      uptime_seconds: engine.getUptimeSeconds(),
      sla: 'Model < 3.2ms | Window 5.0s',
    });
  });

  router.get('/alerts', (req: Request, res: Response) => {
    const limit = Math.max(1, Math.min(200, Number(req.query.limit || 50)));
    const recent = engine.recentAlerts.slice(0, limit);
    res.json({ count: recent.length, alerts: recent });
  });

  router.get('/api/incidents', (_req: Request, res: Response) => {
    const grouped = Array.from(engine.incidents.values()).sort((a, b) =>
      b.last_seen.localeCompare(a.last_seen)
    );
    res.json({ count: grouped.length, incidents: grouped });
  });

  router.get(['/api/flows/recent', '/flows'], (req: Request, res: Response) => {
    const limit = Math.max(1, Math.min(150, Number(req.query.limit || 50)));
    const flows = engine.recentFlows.slice(0, limit);
    res.json({
      count: flows.length,
      flows,
      stats: engine.getStats(),
      capture_status: {
        running: engine.captureRunning,
        serverless: engine.isServerless,
        mode: engine.isServerless ? 'CLOUD_SERVERLESS' : engine.captureRunning ? engine.captureMode : 'IDLE',
        detail: engine.captureDetail,
        interface: engine.settings.capture_interface,
      },
    });
  });

  router.get(['/api/capture/status', '/capture/status'], (_req: Request, res: Response) => {
    res.json({
      running: engine.captureRunning,
      serverless: engine.isServerless,
      mode: engine.isServerless ? 'CLOUD_SERVERLESS' : engine.captureRunning ? engine.captureMode : 'IDLE',
      detail: engine.captureDetail,
      interface: engine.settings.capture_interface,
    });
  });

  router.post(['/api/capture/start', '/capture/start'], (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    if (req.body?.interface) {
      engine.settings.capture_interface = String(req.body.interface).slice(0, 64);
      engine.persistSettings();
    }
    engine.setCaptureRunning(true);
    res.json({
      running: engine.captureRunning,
      serverless: engine.isServerless,
      mode: engine.captureMode,
      detail: engine.captureDetail,
      interface: engine.settings.capture_interface,
    });
  });

  router.post(['/api/capture/stop', '/capture/stop'], (req: Request, res: Response) => {
    if (!auth.requireAuth(req, res)) return;
    engine.setCaptureRunning(false);
    res.json({
      running: false,
      mode: 'IDLE',
      detail: 'Capture stopped by operator',
      interface: engine.settings.capture_interface,
    });
  });

  router.get(['/system/overview', '/api/system/overview'], (req: Request, res: Response) => {
    const workingParam = String(req.query.working_only ?? '1').toLowerCase();
    const workingOnly = workingParam !== '0' && workingParam !== 'false';
    const snapshot = engine.getSystemSnapshot(workingOnly);
    res.json({
      status: 'online',
      timestamp: Number((Date.now() / 1000).toFixed(3)),
      windows_count: snapshot.windows.length,
      windows: snapshot.windows,
      ports_count: snapshot.ports.length,
      working_count: snapshot.ports.filter((p) => p.is_working).length,
      ports: snapshot.ports,
      active_wifi: snapshot.active_wifi,
      all_interfaces: snapshot.all_interfaces,
    });
  });

  router.get(['/system/windows', '/api/system/windows'], (_req: Request, res: Response) => {
    const snapshot = engine.getSystemSnapshot(true);
    res.json({ count: snapshot.windows.length, windows: snapshot.windows });
  });

  router.get(['/system/ports', '/api/system/ports', '/system/sockets', '/api/system/sockets'], (req: Request, res: Response) => {
    const workingParam = String(req.query.working_only ?? '1').toLowerCase();
    const workingOnly = workingParam !== '0' && workingParam !== 'false';
    const snapshot = engine.getSystemSnapshot(workingOnly);
    res.json({
      status: 'online',
      timestamp: Number((Date.now() / 1000).toFixed(3)),
      count: snapshot.ports.length,
      working_only: workingOnly,
      ports: snapshot.ports,
    });
  });

  return router;
}
