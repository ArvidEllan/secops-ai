import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runCtiCheck } from '../src/jobs/cti.js';

const snapshot = (matches) => JSON.stringify({
  stats: { advisories: 8, confirmed_matches: matches.filter((m) => m.status === 'confirmed').length,
           possible_matches: 1, critical_matches: matches.filter((m) => m.band === 'Critical').length },
  fallback_used: false,
  matches,
});

function fakeFetch(matchesByCall) {
  let call = 0;
  return async () => {
    const matches = matchesByCall[Math.min(call++, matchesByCall.length - 1)];
    return { ok: true, status: 200, text: async () => snapshot(matches) };
  };
}

test('cti job alerts once per confirmed match and forgets cleared ones', async () => {
  let saved = null;
  const load = async () => saved ?? {};
  const save = async (s) => { saved = s; };

  const matchA = {
    advisory: { cve_id: 'CVE-2023-22518', title: 'Confluence authz', known_exploited: true, source: 'cisa_kev' },
    status: 'confirmed', band: 'Critical', score: 20,
    affected_apps: [{ app_id: 'SAAS-001', product: 'Confluence', version: '8.4.0', env: 'prod' }],
  };

  globalThis.fetch = fakeFetch([[matchA]]);
  try {
    const r1 = await runCtiCheck(load, save);
    assert.equal(r1.confirmed, 1);
    assert.equal(r1.new_alerts, true);
    assert.ok(saved.cti_alerted['CVE-2023-22518|SAAS-001']);

    const r2 = await runCtiCheck(load, save);
    assert.equal(r2.new_alerts, false, 'must not re-alert the same match');

    // match clears on next check
    globalThis.fetch = fakeFetch([[]]);
    const r3 = await runCtiCheck(load, save);
    assert.ok(!saved.cti_alerted['CVE-2023-22518|SAAS-001'], 'cleared match forgotten');
    assert.equal(r3.critical, 0);
  } finally {
    delete globalThis.fetch.__test;
  }
});

test('cti job ignores possible-status and low-band matches', async () => {
  let saved = null;
  const load = async () => saved ?? {};
  const save = async (s) => { saved = s; };

  globalThis.fetch = fakeFetch([[
    { advisory: { cve_id: 'CVE-A' }, status: 'possible', band: 'Critical', score: 25, affected_apps: [{ app_id: 'X', product: 'p' }] },
    { advisory: { cve_id: 'CVE-B' }, status: 'confirmed', band: 'Medium', score: 6, affected_apps: [{ app_id: 'Y', product: 'q' }] },
  ]]);
  try {
    const r = await runCtiCheck(load, save);
    assert.equal(r.new_alerts, false);
    assert.deepEqual(saved.cti_alerted, {});
  } finally {
    delete globalThis.fetch.__test;
  }
});
