// Small filesystem helpers: JSONL append/read and state persistence.
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';

export async function ensureDir(dir) {
  await fsp.mkdir(dir, { recursive: true });
}

export async function appendJSONL(file, record) {
  await ensureDir(path.dirname(file));
  await fsp.appendFile(file, JSON.stringify(record) + '\n', 'utf8');
}

export function readJSONLSync(file) {
  if (!fs.existsSync(file)) return [];
  const out = [];
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    const t = line.trim();
    if (!t) continue;
    try { out.push(JSON.parse(t)); } catch { /* skip corrupt line */ }
  }
  return out;
}

export async function readState(stateFile, fallback = {}) {
  try {
    return JSON.parse(await fsp.readFile(stateFile, 'utf8'));
  } catch {
    return fallback;
  }
}

export async function writeState(stateFile, state) {
  await ensureDir(path.dirname(stateFile));
  await fsp.writeFile(stateFile, JSON.stringify(state, null, 2), 'utf8');
}
