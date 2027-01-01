// common.mjs — shared upstream fetch, evidence hashing and outcome helpers.
// Every upstream call: an 8s default timeout, exactly one retry, shared
// in-flight dedupe, and the service User-Agent.

import { createHash } from "node:crypto";

export const VERSION = "0.3.0";
export const USER_AGENT = "plumbline-services/0.3.0 (aghaziedavid@gmail.com)";
export const DEADLINE_MS = Number(process.env.REQUEST_DEADLINE_MS || 25_000);

const inflight = new Map();

export class HttpError extends Error {
  constructor(message, extra = {}) {
    super(message);
    this.http = extra.http ?? 503;
    this.status = extra.status || "unavailable";
    Object.assign(this, extra);
  }
}

async function oneFetch(url, { timeoutMs = 8000, headers = {}, method = "GET", body } = {}) {
  // AbortSignal.timeout stays armed until the BODY is consumed, not just the
  // headers — clearing a manual timer at response arrival let slow bodies
  // hang forever.
  return fetch(url, {
    method,
    body,
    signal: AbortSignal.timeout(timeoutMs),
    redirect: "follow",
    headers: { "user-agent": USER_AGENT, accept: "*/*", ...headers },
  });
}

// fetchWithRetry: one retry on network errors, aborts and 5xx/429. 404 and
// other 4xx are returned as-is (they are answers, not failures).
export async function fetchWithRetry(url, opts = {}) {
  let lastErr;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await oneFetch(url, opts);
      if ((res.status >= 500 || res.status === 429) && attempt === 0) continue;
      return res;
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error(`fetch failed for ${url}`);
}

// dedupe: concurrent requests for the same key share one upstream call.
export async function deduped(key, fn) {
  if (inflight.has(key)) return inflight.get(key);
  const p = (async () => {
    try {
      return await fn();
    } finally {
      inflight.delete(key);
    }
  })();
  inflight.set(key, p);
  return p;
}

export function evidenceHash(obj) {
  return createHash("sha256").update(JSON.stringify(obj)).digest("hex");
}

// The three outcome classes. `answer` is always one plain declarative
// sentence stating value, scope, source and time.
export function answered(fields) {
  return { signal_status: "ok", ...fields };
}

export function decline(fields) {
  return {
    signal_status: "not_served",
    answer: fields.answer,
    reason: fields.reason,
    as_of: new Date().toISOString(),
    ...fields,
  };
}

export function upstreamError(message) {
  return new HttpError(message, { http: 503, status: "unavailable" });
}

export function badInput(message) {
  return new HttpError(message, { http: 400, status: "bad_input" });
}

// A tiny TTL cache per service.
export function ttlCache() {
  const map = new Map();
  return {
    get(key) {
      const hit = map.get(key);
      if (!hit) return null;
      if (hit.expires < Date.now()) { map.delete(key); return null; }
      return hit.value;
    },
    set(key, value, ttlMs) {
      map.set(key, { value, expires: Date.now() + ttlMs });
      if (map.size > 2000) {
        const oldest = map.keys().next().value;
        map.delete(oldest);
      }
    },
  };
}
