import path from 'node:path';
import { statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// repo root: services/flows -> services -> root (container layout mounts at /app)
function findRoot() {
  const candidates = [
    process.env.SECOPS_ROOT,
    path.resolve(__dirname, '..', '..', '..'),
    '/app',
    process.cwd(),
  ].filter(Boolean);
  for (const c of candidates) {
    try {
      statSync(path.join(c, 'data', 'seed', 'services.json'));
      return c;
    } catch { /* try next */ }
  }
  return process.cwd();
}

const num = (v, d) => {
  const n = parseInt(v ?? '', 10);
  return Number.isFinite(n) && n > 0 ? n : d;
};

export const config = {
  appName: 'secops-flows',
  version: '2.0.0',

  port: num(process.env.FLOWS_PORT, 9090),
  apiBase: process.env.SECOPS_API_URL ?? 'http://127.0.0.1:8080',

  root: findRoot(),
  get auditDir() { return process.env.SECOPS_AUDIT_DIR ?? path.join(this.root, 'logs', 'mcp-audit'); },
  get reportsDir() { return process.env.SECOPS_REPORTS_DIR ?? path.join(this.root, 'reports', 'weekly'); },
  get runtimeDir() { return process.env.SECOPS_RUNTIME_DIR ?? path.join(this.root, 'data', 'runtime'); },

  auditRetentionDays: num(process.env.AUDIT_RETENTION_DAYS, 90),

  jobs: {
    scan: { intervalSec: num(process.env.SCAN_INTERVAL_SEC, 1800), initialDelaySec: 10 },
    slawatch: { intervalSec: num(process.env.SLA_INTERVAL_SEC, 900), initialDelaySec: 20 },
    cti: { intervalSec: num(process.env.CTI_INTERVAL_SEC, 604800), initialDelaySec: 90 },
    report: { intervalSec: num(process.env.REPORT_INTERVAL_SEC, 604800), initialDelaySec: 60 },
    prune: { intervalSec: num(process.env.PRUNE_INTERVAL_SEC, 86400), initialDelaySec: 120 },
  },
};
