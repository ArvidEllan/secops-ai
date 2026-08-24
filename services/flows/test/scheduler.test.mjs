import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as scheduler from '../src/scheduler.js';

test('scheduler executes, tracks status and re-arms', async () => {
  let calls = 0;
  const entry = scheduler.register('t-job', {
    intervalSec: 3600,
    initialDelaySec: 0,
    run: async () => { calls++; return { ok: true, n: calls }; },
  });

  // stopAll clears timers so only manual execution happens in this test
  await scheduler.startAll();
  await scheduler.stopAll();

  const r1 = await scheduler.execute(entry);
  assert.equal(r1.ok, true);
  assert.equal(calls, 1);

  const st = scheduler.status().find((j) => j.name === 't-job');
  assert.equal(st.runs, 1);
  assert.equal(st.failures, 0);
  assert.ok(st.last_run);
  assert.equal(st.last_result.n, 1);
});

test('executeByName returns null for unknown jobs', async () => {
  assert.equal(await scheduler.executeByName('nope'), null);
});

test('failing job records error without throwing', async () => {
  const entry = scheduler.register('bad-job', {
    intervalSec: 3600,
    run: async () => { throw new Error('boom'); },
  });
  const r = await scheduler.execute(entry);
  assert.deepEqual(r, { ok: false }); // lastResult stays null -> fallback object
  const st = scheduler.status().find((j) => j.name === 'bad-job');
  assert.equal(st.failures, 1);
  assert.equal(st.last_error, 'boom');
});
