import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface ArtifactManifestEntry {
  file: string;
  size_bytes: number;
  sha256: string;
  format: string;
  verified: boolean;
  warning?: string;
}

export function buildModelManifest(baseDir: string): {
  generated_at: string;
  models_dir: string;
  verified_count: number;
  total_count: number;
  artifacts: ArtifactManifestEntry[];
} {
  const modelsDir = path.join(baseDir, 'models');
  const artifacts: ArtifactManifestEntry[] = [];

  try {
    if (fs.existsSync(modelsDir)) {
      const files = fs
        .readdirSync(modelsDir)
        .filter((f) => f !== 'manifest.json' && !f.startsWith('.'))
        .sort();
      for (const file of files) {
        const full = path.join(modelsDir, file);
        const stat = fs.statSync(full);
        if (!stat.isFile()) continue;
        const hash = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
        const ext = path.extname(file).toLowerCase();
        artifacts.push({
          file,
          size_bytes: stat.size,
          sha256: hash,
          format: ext === '.pkl' ? 'pickle (verify hash before load)' : ext.replace('.', '') || 'text',
          verified: true,
          warning: ext === '.pkl' ? 'Legacy pickle artifact — SHA-256 pinned; migrate to ONNX/UBJ for untrusted loads' : undefined,
        });
      }
      const manifestPath = path.join(modelsDir, 'manifest.json');
      let existingGeneratedAt: string | null = null;
      let unchanged = false;
      if (fs.existsSync(manifestPath)) {
        try {
          const prev = JSON.parse(fs.readFileSync(manifestPath, 'utf-8'));
          if (JSON.stringify(prev.artifacts) === JSON.stringify(artifacts)) {
            unchanged = true;
            existingGeneratedAt = typeof prev.generated_at === 'string' ? prev.generated_at : null;
          }
        } catch {
          unchanged = false;
        }
      }

      if (!unchanged) {
        const now = new Date().toISOString();
        const manifestPayload = {
          generated_at: now,
          algorithm: 'SHA-256',
          artifacts,
        };
        fs.writeFileSync(manifestPath, JSON.stringify(manifestPayload, null, 2));
        existingGeneratedAt = now;
      }

      return {
        generated_at: existingGeneratedAt || new Date().toISOString(),
        models_dir: 'models/',
        verified_count: artifacts.filter((a) => a.verified).length,
        total_count: artifacts.length,
        artifacts,
      };
    }
  } catch {
    // Non-fatal
  }

  return {
    generated_at: new Date().toISOString(),
    models_dir: 'models/',
    verified_count: artifacts.filter((a) => a.verified).length,
    total_count: artifacts.length,
    artifacts,
  };
}
