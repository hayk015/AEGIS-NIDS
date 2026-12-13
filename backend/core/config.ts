import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolveProjectRoot(): string {
  const candidate = path.resolve(__dirname, '..', '..');
  if (fs.existsSync(path.join(candidate, 'frontend')) || fs.existsSync(path.join(candidate, 'models'))) {
    return candidate;
  }
  return process.cwd();
}

export const BASE_DIR = resolveProjectRoot();

/**
 * Loads key=value pairs from .env if present without overwriting existing process.env vars.
 */
export function loadEnvFileIfPresent(baseDir = BASE_DIR): void {
  const envPath = path.join(baseDir, '.env');
  if (!fs.existsSync(envPath)) return;
  try {
    const lines = fs.readFileSync(envPath, 'utf-8').split(/\r?\n/);
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const eqIdx = line.indexOf('=');
      if (eqIdx <= 0) continue;
      const key = line.slice(0, eqIdx).trim();
      let val = line.slice(eqIdx + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      if (key && process.env[key] === undefined) {
        process.env[key] = val;
      }
    }
  } catch {
    // Non-fatal
  }
}

loadEnvFileIfPresent(BASE_DIR);

export const FRONTEND_DIR = path.join(BASE_DIR, 'frontend');
export const INDEX_HTML = path.join(FRONTEND_DIR, 'index.html');
export const PORT = Number(process.env.PORT || 3000);
export const HOST = '0.0.0.0';
export const IS_SERVERLESS = Boolean(process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME);
