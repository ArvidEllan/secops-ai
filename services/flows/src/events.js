// Live activity hub: tails the MCP audit/alert JSONL files and fans events out
// to SSE subscribers. Zero dependencies; polling with byte offsets.
import fs from 'node:fs';
import path from 'node:path';

const POLL_MS = 2000;
const HEARTBEAT_MS = 15000;

export class ActivityHub {
  constructor(auditDir) {
    this.auditDir = auditDir;
    this.clients = new Set();
    this.offsets = new Map(); // file -> byte offset
    this.pollTimer = null;
    this.beatTimer = null;
  }

  start() {
    fs.mkdirSync(this.auditDir, { recursive: true });
    this.pollTimer = setInterval(() => this.poll(), POLL_MS);
    this.pollTimer.unref?.();
    this.beatTimer = setInterval(() => this.broadcast('ping', { ts: Date.now() }), HEARTBEAT_MS);
    this.beatTimer.unref?.();
  }

  stop() {
    clearInterval(this.pollTimer);
    clearInterval(this.beatTimer);
    for (const res of this.clients) res.end();
    this.clients.clear();
  }

  subscribe(res) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write(`event: hello\ndata: {"ok":true}\n\n`);
    this.clients.add(res);
    res.on('close', () => this.clients.delete(res));
    return res;
  }

  broadcast(event, payload) {
    const frame = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const res of this.clients) {
      try { res.write(frame); } catch { this.clients.delete(res); }
    }
  }

  poll() {
    let files = [];
    try {
      files = fs.readdirSync(this.auditDir)
        .filter((f) => f.endsWith('.jsonl'))
        .sort();
    } catch { return; }

    for (const file of files) {
      const full = path.join(this.auditDir, file);
      let size = -1;
      try { size = fs.statSync(full).size; } catch { continue; }

      let offset = this.offsets.get(file) ?? 0;
      if (size < offset) offset = 0; // truncated/rotated
      if (size === offset) continue;

      const kind = file.startsWith('alerts') ? 'alert' : 'audit';
      try {
        const fh = fs.openSync(full, 'r');
        const len = size - offset;
        const buf = Buffer.alloc(len);
        fs.readSync(fh, buf, 0, len, offset);
        fs.closeSync(fh);

        // only emit complete lines (terminated by \n); keep remainder for next poll
        const text = buf.toString('utf8');
        const lastNL = text.lastIndexOf('\n');
        if (lastNL === -1) continue;
        for (const line of text.slice(0, lastNL).split('\n')) {
          const t = line.trim();
          if (!t) continue;
          try { this.broadcast(kind, JSON.parse(t)); } catch { /* skip malformed */ }
        }
        this.offsets.set(file, offset + Buffer.byteLength(text.slice(0, lastNL + 1), 'utf8'));
      } catch (err) {
        console.error('[hub] read error:', err.message);
      }
    }
  }
}
