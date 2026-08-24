import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isAuditFileExpired, filterAlertsByAge } from '../src/jobs/prune.js';
import { renderReport } from '../src/jobs/report.js';
import { runSLAWatch } from '../src/jobs/slawatch.js';

const NOW = new Date('2026-08-23T12:00:00Z');

// ---------- prune ----------

test('audit files older than retention are expired', () => {
  assert.equal(isAuditFileExpired('audit-2026-05-01.jsonl', NOW, 90), true);   // 114 days old
  assert.equal(isAuditFileExpired('audit-2026-08-01.jsonl', NOW, 90), false);  // 22 days old
  assert.equal(isAuditFileExpired('alerts.jsonl', NOW, 90), false);            // not an audit file
  assert.equal(isAuditFileExpired('random.txt', NOW, 90), false);
});

test('alert filtering keeps fresh records and drops expired ones', () => {
  const content = [
    JSON.stringify({ timestamp: '2026-08-22T10:00:00Z', type: 'policy_violation' }),
    JSON.stringify({ timestamp: '2026-04-01T10:00:00Z', type: 'pii_egress' }),
    'not json but must survive',
    '',
  ].join('\n');
  const { content: kept, removed } = filterAlertsByAge(content, NOW, 90);
  assert.equal(removed, 1);
  assert.ok(kept.includes('policy_violation'));
  assert.ok(!kept.includes('pii_egress'));
  assert.ok(kept.includes('not json but must survive'), 'unparseable records must never be destroyed');
});

test('filtering everything yields empty content', () => {
  const content = JSON.stringify({ timestamp: '2020-01-01T00:00:00Z' });
  const { content: kept, removed } = filterAlertsByAge(content, NOW, 90);
  assert.equal(removed, 1);
  assert.equal(kept, '');
});

// ---------- report ----------

const fixture = {
  summary: {
    generated_at: '2026-08-23T12:00:00Z',
    services: { total: 10, critical: 3, high: 4, internet_exposed: 5 },
    vulnerabilities: { total: 6, open: 5, in_progress: 1, by_band: { Critical: 2, High: 2, Medium: 1, Low: 1 }, known_exploited: 3 },
    findings: { total: 6, by_band: { Critical: 0, High: 0, Medium: 0, Low: 0 } },
    controls_applied_last_30d: 2,
    sla: { breached_count: 2, breached_ids: ['CVE-2024-3094 on Identity Gateway'], due_soon_count: 1 },
    attack_surface: {
      exposure_index: 41.7, total_assets: 34,
      top_risks: [{ asset: 'legacy-billing.meridianfi.io', asset_type: 'website', score: 25, band: 'Critical', top_issue: 'cert_expired: certificate expired' }],
    },
    security_alerts_7d: 4,
    top_risks: [{ kind: 'vulnerability', id: 'CVE-2024-3094', label: 'CVE-2024-3094 (Identity Gateway)', score: 25, band: 'Critical' }],
  },
  sla: { items: [{ id: 'X-1', state: 'breached', band: 'Critical', score: 20, title: 't', discovered: '2026-07-01' }] },
  exposure: { top_risks: [{ asset: 'a', asset_type: 'ip', score: 15, band: 'Critical', top_issue: 'x' }] },
  controls: [{ date_applied: '2026-07-05', description: 'Enabled WAF', control_type: 'likelihood_reduction', risk_reduction: '16 -> 9' }],
};

test('weekly report renders all key sections', () => {
  const md = renderReport(fixture);
  for (const section of ['# SecOps Weekly Report — 2026-08-23', '## Posture snapshot', '## Top risks',
    '## Attack-surface exposures', '## SLA breaches', '## Recent control deployments']) {
    assert.ok(md.includes(section), `missing section: ${section}`);
  }
  assert.ok(md.includes('CVE-2024-3094'));
  assert.ok(md.includes('41.7'), 'exposure index present');
  assert.ok(md.includes('legacy-billing.meridianfi.io'));
});

// ---------- sla watch dedupe ----------

test('sla watch alerts once per item and forgets recovered items', async () => {
  let saved = null;
  const load = async () => saved ?? {};
  const save = async (s) => { saved = s; };

  const slaPayload = {
    counts: { due_soon: 1 },
    items: [
      { id: 'A', state: 'breached', band: 'Critical', score: 25, title: 'alpha', discovered: '2026-07-01' },
      { id: 'B', state: 'on_track', band: 'Low', score: 2, title: 'beta', discovered: '2026-08-01' },
    ],
  };

  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => ({
    ok: true,
    status: 200,
    text: async () => url.endsWith('/api/sla') ? JSON.stringify(slaPayload) : JSON.stringify({ blocked: false }),
  });

  try {
    const r1 = await runSLAWatch(load, save);
    assert.equal(r1.breached, 1);
    assert.equal(r1.new_alerts, 1);

    const r2 = await runSLAWatch(load, save);
    assert.equal(r2.new_alerts, 0, 'must not re-alert the same breach');

    // B breaches later; A recovers
    slaPayload.items[1].state = 'breached';
    delete slaPayload.items[0];
    const r3 = await runSLAWatch(load, save);
    assert.equal(r3.new_alerts, 1, 'new breach should alert');
    assert.ok(!saved.sla_alerted.A, 'recovered item forgotten');
  } finally {
    globalThis.fetch = origFetch;
  }
});
