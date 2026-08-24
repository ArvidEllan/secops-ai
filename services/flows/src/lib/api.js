// Thin HTTP client for the Go core API.
import { config } from '../config.js';

export async function api(path, options = {}) {
  const url = `${config.apiBase}${path}`;
  const res = await fetch(url, {
    ...options,
    headers: { 'Content-Type': 'application/json', ...(options.headers ?? {}) },
  });
  const text = await res.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = { raw: text }; }
  if (!res.ok) {
    const err = new Error(`API ${path} -> ${res.status}: ${text.slice(0, 200)}`);
    err.status = res.status;
    err.body = body;
    throw err;
  }
  return body;
}

export const get = (p) => api(p);
export const post = (p, body) => api(p, { method: 'POST', body: JSON.stringify(body ?? {}) });

/**
 * Route a notification through the MCP guard's controlled-write path
 * (slack.post_message is the allow-listed op). The core API masks the payload,
 * enforces policy, writes an audit record and raises alerts on violations.
 */
export async function notifySlack(message) {
  return post('/api/mcp/invoke', {
    server: 'slack',
    tool: 'post_message',
    operation_type: 'write',
    payload: { text: message },
  });
}
