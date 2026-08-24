// Surface scan job: triggers a passive assessment in the core API, then
// routes a Slack notification through the guard if new critical exposures
// appeared vs the previous scan.
import { post, notifySlack } from '../lib/api.js';

export async function runSurfaceScan() {
  const { scan, diff_vs_previous: diff } = await post('/api/asm/scans', { trigger: 'scheduled' });

  const result = {
    scan_id: scan.id,
    assets: scan.assets_scanned,
    issues: scan.issues_found,
    new_critical: diff?.new_critical?.length ?? null,
    notified: false,
  };

  const criticalNew = (diff?.new_critical ?? []).filter((i) => i.weight >= 2);
  if (criticalNew.length > 0) {
    const lines = criticalNew.slice(0, 5).map((i) => `• [${i.asset_type}] ${i.asset}: ${i.code} — ${i.detail}`);
    const msg = `[SecOps AI] surface scan ${scan.id}: ${criticalNew.length} NEW high-weight exposure(s)\n${lines.join('\n')}`;
    await notifySlack(msg);
    result.notified = true;
  }
  return result;
}
