// SLA watch job: polls the SLA clock and alerts (via the guard's
// controlled-write path) when items breach their response window.
import { get, notifySlack } from '../lib/api.js';

export async function runSLAWatch(loadState, saveState) {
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

  // forget items that recovered so a future re-breach alerts again
  const stillBreached = new Set(breached.map((i) => i.id));
  for (const id of Object.keys(seen)) {
    if (!stillBreached.has(id)) delete seen[id];
  }

  await saveState({ ...state, sla_alerted: seen });
  return { breached: breached.length, due_soon: sla.counts?.due_soon ?? 0, new_alerts: fresh.length, notified };
}
