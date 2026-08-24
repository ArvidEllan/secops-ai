// secops-flows entrypoint: wires config, scheduler, jobs and the SSE hub.
import path from 'node:path';
import { config } from './config.js';
import * as scheduler from './scheduler.js';
import { ActivityHub } from './events.js';
import { createServer } from './server.js';
import { readState, writeState } from './lib/store.js';
import { runSurfaceScan } from './jobs/surface-scan.js';
import { runSLAWatch } from './jobs/slawatch.js';
import { runCtiCheck } from './jobs/cti.js';
import { runWeeklyReport } from './jobs/report.js';
import { runPrune } from './jobs/prune.js';

const stateFile = path.join(config.runtimeDir, 'flows-state.json');

scheduler.register('scan', {
  intervalSec: config.jobs.scan.intervalSec,
  initialDelaySec: config.jobs.scan.initialDelaySec,
  run: runSurfaceScan,
});

scheduler.register('slawatch', {
  intervalSec: config.jobs.slawatch.intervalSec,
  initialDelaySec: config.jobs.slawatch.initialDelaySec,
  run: () => runSLAWatch(
    () => readState(stateFile),
    (s) => writeState(stateFile, s),
  ),
});

scheduler.register('cti', {
  intervalSec: config.jobs.cti.intervalSec,
  initialDelaySec: config.jobs.cti.initialDelaySec,
  run: () => runCtiCheck(
    () => readState(stateFile),
    (s) => writeState(stateFile, s),
  ),
});

scheduler.register('report', {
  intervalSec: config.jobs.report.intervalSec,
  initialDelaySec: config.jobs.report.initialDelaySec,
  run: runWeeklyReport,
});

scheduler.register('prune', {
  intervalSec: config.jobs.prune.intervalSec,
  initialDelaySec: config.jobs.prune.initialDelaySec,
  run: () => runPrune(),
});

const hub = new ActivityHub(config.auditDir);
hub.start();

const app = createServer({ hub, scheduler });
app.listen(config.port, '0.0.0.0', () => {
  console.log(`secops-flows v${config.version} on :${config.port} (api=${config.apiBase})`);
  console.log(`  SSE stream : http://0.0.0.0:${config.port}/events`);
  console.log('  job control: POST /jobs/run/{scan|slawatch|cti|report|prune}');
});

await scheduler.startAll();

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, async () => {
    console.log(`\n${sig} received, shutting down...`);
    await scheduler.stopAll();
    hub.stop();
    app.close();
    process.exit(0);
  });
}
