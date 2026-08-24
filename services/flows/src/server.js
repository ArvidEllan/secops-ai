// secops-flows HTTP surface: health, job status/trigger and the SSE stream.
import http from 'node:http';
import { config } from './config.js';

export function createServer({ hub, scheduler }) {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host ?? 'localhost'}`);
    const path = url.pathname;

    try {
      if (path === '/healthz') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          status: 'ok',
          service: config.appName,
          version: config.version,
          api: config.apiBase,
          time: new Date().toISOString(),
          sse_clients: hub ? hub.clients.size : 0,
        }));
        return;
      }

      if (path === '/jobs/status') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jobs: scheduler.status() }));
        return;
      }

      if (path === '/events') {
        if (!hub) { res.writeHead(503); res.end('event hub unavailable'); return; }
        hub.subscribe(res);
        return;
      }

      const runMatch = /^\/jobs\/run\/([\w-]+)$/.exec(path);
      if (runMatch && req.method === 'POST') {
        const result = await scheduler.executeByName(runMatch[1]);
        if (result === null) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: `unknown job '${runMatch[1]}'` }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(result));
        return;
      }

      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'not found' }));
    } catch (err) {
      console.error('[http]', err);
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: err.message }));
    }
  });
}
