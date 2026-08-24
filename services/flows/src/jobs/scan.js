// Surface scan job: triggers a passive assessment in the core API, then
// routes a Slack notification through the guard if new critical exposures
// appeared vs the previous scan.
import { post, get, notifySlack } from '../lib/api.js';

export async function runScanJob() {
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

export async function runSLAWatch(stateFile, loadState, saveState) {
  const sla = await get('/api/sla');
  const state = await loadState();
  const seen = state.sla_alerted ?? {};

  const breached = (sla.items ?? []).filter((i) => i.state === 'breached');
  const fresh = breached.filter((i) => !seen[i.id]);
  let notified = false;

  for (const item of fresh) {
    await notifySlack(
      `[SecOps AI] SLA BREACHED (${item.band}, score ${item.score}): ${item.id} — ${item.title}. Discovered ${item.discovered}; remediation overdue.`
    );
    seen[item.id] = new Date().toISOString();
    notified = true;
  }

  // forget items that are no longer breached so re-breaches alert again
  const stillBreached = new Set(breached.map((i) => i.id));
  for (const id of Object.keys(seen)) {
    if (!stillBreached.has(id)) delete seen[id];
  }

  await saveState({ ...state, sla_alerted: seen });
  return { breached: breached.length, due_soon: sla.counts?.due_soon ?? 0, new_alerts: fresh.length, notified };
}
