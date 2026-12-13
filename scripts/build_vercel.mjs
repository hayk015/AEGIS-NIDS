import fs from 'node:fs';
import path from 'node:path';

const root = process.cwd();
const publicDir = path.join(root, 'public');

fs.rmSync(publicDir, { recursive: true, force: true });
fs.mkdirSync(path.join(publicDir, 'assets'), { recursive: true });
fs.mkdirSync(path.join(publicDir, 'results'), { recursive: true });

fs.cpSync(path.join(root, 'frontend', 'assets'), path.join(publicDir, 'assets'), {
  recursive: true,
});

for (const sub of ['graphs', 'confusion_matrices', 'metrics']) {
  const src = path.join(root, 'results', sub);
  if (fs.existsSync(src)) {
    fs.cpSync(src, path.join(publicDir, 'results', sub), { recursive: true });
  }
}

console.log('[build:vercel] Staged static CDN assets into public/assets and public/results.');
