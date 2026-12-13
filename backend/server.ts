import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { app, engine } from './app.js';
import { HOST, IS_SERVERLESS, PORT } from './core/config.js';

const tlsCertPath = process.env.AEGIS_TLS_CERT?.trim();
const tlsKeyPath = process.env.AEGIS_TLS_KEY?.trim();
const useHttps = Boolean(tlsCertPath && tlsKeyPath && fs.existsSync(tlsCertPath) && fs.existsSync(tlsKeyPath));

if (!IS_SERVERLESS) {
  const server = useHttps
    ? https.createServer(
        {
          cert: fs.readFileSync(tlsCertPath!),
          key: fs.readFileSync(tlsKeyPath!),
        },
        app
      )
    : http.createServer(app);

  server.listen(PORT, HOST, () => {
    const proto = useHttps ? 'https' : 'http';
    console.log(`========================================================================`);
    console.log(`   [AEGIS-NIDS v3] PRODUCTION HYBRID ENTERPRISE DASHBOARD & API ONLINE`);
    console.log(`========================================================================`);
    console.log(`   Dashboard URL   : ${proto}://localhost:${PORT}/`);
    console.log(`   Capture Sensor  : ${engine.captureMode} (${engine.captureDetail})`);
    console.log(`   Active Engine   : ${engine.getActiveModelLabel()} | Dataset: ${engine.trainedBundle.dataset_name}`);
    console.log(`   SQLite DB       : ${engine.storage.dbPath}`);
    console.log(`   Security        : Timing-safe Auth, Explicit CORS, Hardened SSRF, Rate Limit`);
    console.log(`========================================================================`);
  });

  let shuttingDown = false;
  const gracefulShutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[AEGIS-NIDS] Received ${signal}; closing sensor, HTTP server, and SQLite cleanly...`);
    server.close(() => {
      engine.shutdown();
      process.exit(0);
    });
    setTimeout(() => {
      engine.shutdown();
      process.exit(0);
    }, 4000).unref();
  };

  process.on('SIGINT', () => gracefulShutdown('SIGINT'));
  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
}

export { app, engine };
export default app;
