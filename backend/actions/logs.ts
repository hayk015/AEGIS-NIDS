import fs from 'node:fs';
import path from 'node:path';
import { formatCsvRow } from '../ml/datasets.js';

const MAX_LOG_BYTES = 5 * 1024 * 1024;

/**
 * Appends a CSV row to logsDir/filename with automatic 5 MB log rotation and formula neutralization.
 */
export function appendRotatedCsv(
  logsDir: string,
  filename: string,
  headerValues: string[],
  rowValues: unknown[]
): void {
  try {
    const full = path.join(logsDir, filename);
    if (fs.existsSync(full)) {
      const stat = fs.statSync(full);
      if (stat.size >= MAX_LOG_BYTES) {
        const rotated = `${full}.1`;
        if (fs.existsSync(rotated)) fs.unlinkSync(rotated);
        fs.renameSync(full, rotated);
      }
    }
    if (!fs.existsSync(full)) {
      fs.writeFileSync(full, formatCsvRow(headerValues) + '\n');
    }
    fs.appendFileSync(full, formatCsvRow(rowValues) + '\n');
  } catch {
    // Non-fatal
  }
}
