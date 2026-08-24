// Interval-based scheduler with per-job status tracking.
const jobs = new Map();

export function register(name, { intervalSec, initialDelaySec = 5, run }) {
  if (jobs.has(name)) throw new Error(`job '${name}' already registered`);
  const entry = {
    name,
    intervalSec,
    run,
    timer: null,
    lastRun: null,
    lastResult: null,
    lastDurationMs: null,
    nextRun: null,
    runs: 0,
    failures: 0,
    running: false,
  };
  jobs.set(name, entry);
  return entry;
}

export async function startAll() {
  for (const entry of jobs.values()) schedule(entry, (entry.initialDelaySec ?? 5) * 1000);
}

export async function stopAll() {
  for (const entry of jobs.values()) {
    if (entry.timer) clearTimeout(entry.timer);
    entry.timer = null;
    entry.nextRun = null;
  }
}

function schedule(entry, delayMs) {
  if (entry.timer) clearTimeout(entry.timer);
  entry.nextRun = new Date(Date.now() + delayMs).toISOString();
  entry.timer = setTimeout(() => execute(entry), delayMs);
  entry.timer.unref?.();
}

export async function execute(entry) {
  if (entry.running) return { skipped: true, reason: 'already running' };
  entry.running = true;
  const started = Date.now();
  try {
    entry.lastResult = await entry.run();
    entry.runs++;
    entry.lastError = null;
  } catch (err) {
    entry.failures++;
    entry.lastError = err.message;
    console.error(`[job:${entry.name}] failed:`, err.message);
  } finally {
    entry.running = false;
    entry.lastRun = new Date().toISOString();
    entry.lastDurationMs = Date.now() - started;
    if (entry.timer !== null) schedule(entry, entry.intervalSec * 1000); // re-arm unless stopped
  }
  return entry.lastResult ?? { ok: !entry.lastError };
}

export function get(name) {
  return jobs.get(name) ?? null;
}

export async function executeByName(name) {
  const entry = jobs.get(name);
  if (!entry) return null;
  return execute(entry);
}

export function status() {
  return [...jobs.values()].map((e) => ({
    name: e.name,
    interval_sec: e.intervalSec,
    last_run: e.lastRun,
    next_run: e.nextRun,
    last_duration_ms: e.lastDurationMs,
    runs: e.runs,
    failures: e.failures,
    running: e.running,
    last_error: e.lastError ?? null,
    last_result: summarize(e.lastResult),
  }));
}

function summarize(result) {
  if (result === null || result === undefined) return null;
  if (typeof result !== 'object') return result;
  const out = {};
  for (const [k, v] of Object.entries(result)) {
    if (typeof v === 'object' && v !== null) out[k] = Array.isArray(v) ? `${v.length} items` : '{...}';
    else out[k] = v;
  }
  return out;
}
