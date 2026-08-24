// Weekly cyber threat-intelligence job: triggers the core API check
// (CISA KEV + NVD vs the SaaS inventory) and alerts on NEW confirmed
// critical/high matches through the guard's controlled-write path.
import { post, notifySlack } from '../lib/api.js';

export async function runCtiCheck(loadState, saveState) {
  const snap = await post('/api/cti/check', { source: 'auto', trigger: 'scheduled' });

  const state = await loadState();
  const seen = state.cti_alerted ?? {};

  const notable = (snap.matches ?? []).filter(
    (m) => m.status === 'confirmed' && (m.band === 'Critical' || m.band === 'High')
  );
  let notified = false;

  for (const m of notable) {
    const key = `${m.advisory.cve_id}|${(m.affected_apps ?? []).map((a) => a.app_id).join(',')}`;
    if (seen[key]) continue;

    const apps = (m.affected_apps ?? [])
      .map((a) => `${a.product}${a.version ? ` ${a.version}` : ''} (${a.env})`)
      .join(', ');
    await notifySlack(
      `[SecOps AI] CTI match ${m.advisory.cve_id} [${m.band}, score ${m.score}] CONFIRMED on: ${apps}\n` +
      `${m.advisory.title}\n` +
      `Source: CISA KEV=${m.advisory.known_exploited ? 'actively exploited' : m.advisory.source}` +
      `${m.advisory.due_date ? `, remediation due ${m.advisory.due_date}` : ''}`
    );
    seen[key] = new Date().toISOString();
    notified = true;
  }

  // forget entries that no longer qualify so re-emergence re-alerts
  const stillNotable = new Set(notable.map((m) => `${m.advisory.cve_id}|${(m.affected_apps ?? []).map((a) => a.app_id).join(',')}`));
  for (const k of Object.keys(seen)) {
    if (!stillNotable.has(k)) delete seen[k];
  }

  await saveState({ ...state, cti_alerted: seen });
  return {
    advisories: snap.stats?.advisories ?? 0,
    confirmed: snap.stats?.confirmed_matches ?? 0,
    possible: snap.stats?.possible_matches ?? 0,
    critical: snap.stats?.critical_matches ?? 0,
    new_alerts: notified,
    fallback_used: !!snap.fallback_used,
  };
}
