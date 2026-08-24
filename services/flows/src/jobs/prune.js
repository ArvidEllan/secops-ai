// Audit retention job: enforces the 90-day retention target.
// audit-YYYY-MM-DD.jsonl files are deleted by their filename date;
// alerts.jsonl is filtered by per-record timestamp and rewritten.
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { config } from '../config.js';

export function isAuditFileExpired(filename, now, retentionDays) {
  const m = /^audit-(\d{4}-\d{2}-\d{2})\.jsonl$/.exec(filename);
  if (!m) return false;
  const fileDate = new Date(`${m[1]}T00:00:00Z`).getTime();
  return now.getTime() - fileDate > retentionDays * 86400_000;
}

export function filterAlertsByAge(content, now, retentionDays) {
  const cutoff = now.getTime() - retentionDays * 86400_000;
  const kept = [];
  let removed = 0;
  for (const line of content.split('\n')) {
    const t = line.trim();
    if (!t) continue;
    try {
      const rec = JSON.parse(t);
      if (new Date(rec.timestamp).getTime() >= cutoff) kept.push(t);
      else removed++;
    } catch {
      kept.push(t); // never destroy unparseable records silently
    }
  }
  return { content: kept.length ? kept.join('\n') + '\n' : '', removed };
}

export async function runPrune(now = new Date()) {
  const dir = config.auditDir;
  await fsp.mkdir(dir, { recursive: true });
  let filesRemoved = 0;
  let alertsRemoved = 0;

  for (const f of await fsp.readdir(dir)) {
    const full = path.join(dir, f);
    if (isAuditFileExpired(f, now, config.auditRetentionDays)) {
      await fsp.rm(full);
      filesRemoved++;
    } else if (f === 'alerts.jsonl') {
      const content = await fsp.readFile(full, 'utf8').catch(() => '');
      if (content) {
        const { content: kept, removed } = filterAlertsByAge(content, now, config.auditRetentionDays);
        alertsRemoved += removed;
        if (removed > 0) await fsp.writeFile(full, kept, 'utf8');
      }
    }
  }
  // touch marker so operators can verify the job ran
  await fsp.writeFile(path.join(dir, '.last-prune'), `${now.toISOString()} removed=${filesRemoved} files, ${alertsRemoved} alerts\n`);
  void fs;
  return { files_removed: filesRemoved, alerts_removed: alertsRemoved, retention_days: config.auditRetentionDays };
}
