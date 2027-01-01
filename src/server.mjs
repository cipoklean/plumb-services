// server.mjs — plumb-services HTTP surface. One process, eleven independent
// miner services mounted by prefix: /fx, /certs, /cve, /sanctions, /asx,
// /dns, /weather, /registry, /peg, /poison and /dest. GET and strict-JSON POST
// on business routes; unknown paths 404; wrong methods 405. Logs carry request
// id, path, result class and latency — never raw query text.

import http from "node:http";
import { randomUUID } from "node:crypto";
import { VERSION, DEADLINE_MS, evidenceHash } from "./common.mjs";
import { rateHandler, convertHandler, fxHealth } from "./fx.mjs";
import { verifyHost, certsHealth } from "./certs.mjs";
import { lookupCve, cveHealth } from "./cve.mjs";
import { screenName, initSanctions, sanctionsHealth } from "./sanctions.mjs";
import { priceHandler, asxHealth } from "./asx.mjs";
import { lookupHandler, emailSecurityHandler, dnsHealth } from "./dns.mjs";
import { temperatureHandler, weatherHealth } from "./weather.mjs";
import { lookupCompany, registryHealth } from "./registry.mjs";
import { pegHandler, pegHealth } from "./peg.mjs";
import { poisonHandler, poisonHealth } from "./poison.mjs";
import { destHandler, destHealth } from "./dest.mjs";

const PORT = Number(process.env.PORT || 8716);
const HOST = process.env.HOST || "127.0.0.1";
const STARTED_AT = new Date().toISOString();

const stats = { requests: 0, ok: 0, errors: 0, declines: 0, by_path: {} };

const MAX_BODY_BYTES = 64 * 1024;

async function readBody(req, deadlineAt) {
  let timer;
  const expiry = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(Object.assign(new Error("request deadline exceeded while reading body"), { http: 504 }));
    }, Math.max(1, deadlineAt - Date.now()));
  });
  const consume = (async () => {
    const chunks = [];
    let size = 0;
    for await (const c of req) {
      chunks.push(c);
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        throw Object.assign(new Error(`request body exceeds ${MAX_BODY_BYTES} bytes`), { http: 400 });
      }
    }
    return Buffer.concat(chunks).toString("utf8");
  })();
  consume.catch(() => {});
  let text;
  try {
    text = (await Promise.race([consume, expiry])).trim();
  } finally {
    clearTimeout(timer);
  }
  if (!text) throw Object.assign(new Error("empty POST body: send a JSON object"), { http: 400 });
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw Object.assign(new Error("invalid JSON request body"), { http: 400 });
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw Object.assign(new Error("POST body must be a plain JSON object"), { http: 400 });
  }
  return parsed;
}

const bad = (msg) => Object.assign(new Error(msg), { http: 400 });

function pickParam(key, body, searchParams) {
  const values = [];
  const b = body?.[key];
  if (body && key in body && b === null) throw bad(`invalid null ${key} in request body`);
  if (b != null) values.push(b);
  for (const v of searchParams.getAll(key)) values.push(v);
  const distinct = [...new Set(values.map((v) => String(v).trim()))];
  if (distinct.length > 1) throw bad(`conflicting ${key} values in request`);
  return values.length ? values[0] : null;
}

const ROUTES = [
  {
    service: "fx",
    paths: ["/fx/v1/rate", "/fx/v1/convert"],
    healthPaths: ["/fx/health"],
    handle: async (pathname, params) => {
      if (pathname === "/fx/v1/rate") return rateHandler({ currency: params.currency });
      return convertHandler({ from_currency: params.from_currency, to_currency: params.to_currency, amount: params.amount });
    },
    paramKeys: { "/fx/v1/rate": ["currency"], "/fx/v1/convert": ["from_currency", "to_currency", "amount"] },
    health: fxHealth,
    healthExtra: () => ({ service: "plumbline-fx" }),
  },
  {
    service: "certs",
    paths: ["/certs/v1/verify"],
    healthPaths: ["/certs/health"],
    handle: async (_p, params) => verifyHost(params.host),
    paramKeys: { "/certs/v1/verify": ["host"] },
    health: certsHealth,
    healthExtra: () => ({ service: "plumbline-certs" }),
  },
  {
    service: "cve",
    paths: ["/cve/v1/score"],
    healthPaths: ["/cve/health"],
    handle: async (_p, params) => lookupCve(params.cve_id),
    paramKeys: { "/cve/v1/score": ["cve_id"] },
    health: cveHealth,
    healthExtra: () => ({ service: "plumbline-cve" }),
  },
  {
    service: "sanctions",
    paths: ["/sanctions/v1/screen"],
    healthPaths: ["/sanctions/health"],
    handle: async (_p, params) => screenName(params.name),
    paramKeys: { "/sanctions/v1/screen": ["name"] },
    health: sanctionsHealth,
    healthExtra: () => ({ service: "plumbline-sanctions" }),
  },
  {
    service: "asx",
    paths: ["/asx/v1/price"],
    healthPaths: ["/asx/health"],
    handle: async (_p, params) => priceHandler({ ticker: params.ticker }),
    paramKeys: { "/asx/v1/price": ["ticker"] },
    health: asxHealth,
    healthExtra: () => ({ service: "plumbline-asx" }),
  },
  {
    service: "dns",
    paths: ["/dns/v1/lookup", "/dns/v1/email-security"],
    healthPaths: ["/dns/health"],
    handle: async (pathname, params) => {
      if (pathname === "/dns/v1/lookup") return lookupHandler({ name: params.name, record_type: params.record_type });
      return emailSecurityHandler({ domain: params.domain, record_type: params.record_type });
    },
    paramKeys: {
      "/dns/v1/lookup": ["name", "record_type"],
      "/dns/v1/email-security": ["domain", "record_type"],
    },
    health: dnsHealth,
    healthExtra: () => ({ service: "plumbline-dns" }),
  },
  {
    service: "weather",
    paths: ["/weather/v1/temperature"],
    healthPaths: ["/weather/health"],
    handle: async (_p, params) => temperatureHandler({ location: params.location }),
    paramKeys: { "/weather/v1/temperature": ["location"] },
    health: weatherHealth,
    healthExtra: () => ({ service: "plumbline-weather" }),
  },
  {
    service: "registry",
    paths: ["/registry/v1/company"],
    healthPaths: ["/registry/health"],
    handle: async (_p, params) => lookupCompany({ company: params.company, jurisdiction: params.jurisdiction }),
    paramKeys: { "/registry/v1/company": ["company", "jurisdiction"] },
    health: registryHealth,
    healthExtra: () => ({ service: "plumbline-registry" }),
  },
  {
    service: "peg",
    paths: ["/peg/v1/price"],
    healthPaths: ["/peg/health"],
    handle: async (_p, params) => pegHandler({ stablecoin: params.stablecoin, chain: params.chain }),
    paramKeys: { "/peg/v1/price": ["stablecoin", "chain"] },
    health: pegHealth,
    healthExtra: () => ({ service: "plumbline-peg" }),
  },
  {
    service: "poison",
    paths: ["/poison/v1/check"],
    healthPaths: ["/poison/health"],
    handle: async (_p, params) => poisonHandler({
      address: params.address,
      chain: params.chain,
      intended_address: params.intended_address,
      wallet: params.wallet,
    }),
    paramKeys: { "/poison/v1/check": ["address", "chain", "intended_address", "wallet"] },
    health: poisonHealth,
    healthExtra: () => ({ service: "plumbline-poison" }),
  },
  {
    service: "dest",
    paths: ["/dest/v1/verify"],
    healthPaths: ["/dest/health"],
    handle: async (_p, params) => destHandler({
      address: params.address,
      recipient: params.recipient,
      chain: params.chain,
      asset: params.asset,
    }),
    paramKeys: { "/dest/v1/verify": ["address", "recipient", "chain", "asset"] },
    health: destHealth,
    healthExtra: () => ({ service: "plumbline-dest" }),
  },
];

function routeFor(pathname) {
  for (const r of ROUTES) {
    if (r.paths.includes(pathname)) return { route: r, kind: "business" };
    if (r.healthPaths.includes(pathname)) return { route: r, kind: "health" };
  }
  if (pathname === "/health") return { route: null, kind: "root-health" };
  return null;
}

const server = http.createServer(async (req, res) => {
  const started = Date.now();
  const deadlineAt = started + DEADLINE_MS;
  const jsonEarly = (code, obj, headers = {}) => {
    res.writeHead(code, { "content-type": "application/json", ...headers });
    res.end(JSON.stringify(obj));
  };
  let url;
  try {
    // fixed base: a garbage Host header or request target must never be
    // able to throw the process away
    url = new URL(req.url, "http://plumb-services.local");
  } catch {
    jsonEarly(400, { signal_status: "error", error: "unparsable request target" });
    return;
  }
  try {
    await handleRequest(req, res, url, started, deadlineAt, jsonEarly);
  } catch (e) {
    console.error(JSON.stringify({ ts: new Date().toISOString(), err: "handler_crash", msg: String(e?.message || e).slice(0, 200) }));
    if (!res.headersSent) {
      jsonEarly(500, { signal_status: "error", error: "internal error" });
    }
    try { res.end(); } catch { /* ignore */ }
  }
});

async function handleRequest(req, res, url, started, deadlineAt, json) {
  const pathname = url.pathname.replace(/\/+$/, "") || "/";
  const match = routeFor(pathname);

  if (!match) {
    json(404, { error: `unknown path ${pathname}`, paths: ["/health", ...ROUTES.flatMap((r) => [...r.paths, ...r.healthPaths])] });
    return;
  }
  if (req.method !== "GET" && req.method !== "POST") {
    json(405, { error: `method ${req.method} not supported on ${pathname}`, allow: ["GET", "POST"] }, { allow: "GET, POST" });
    return;
  }
  if (match.kind === "root-health") {
    json(200, { ok: true, service: "plumb-services", version: VERSION, started_at: STARTED_AT, as_of: new Date().toISOString(), services: ROUTES.map((r) => r.service), stats });
    return;
  }
  if (match.kind === "health") {
    json(200, {
      ok: true,
      version: VERSION,
      started_at: STARTED_AT,
      as_of: new Date().toISOString(),
      ...match.route.healthExtra(),
      ...match.route.health(),
    });
    return;
  }

  // business route
  let resultClass = "error";
  try {
    const body = req.method === "POST" ? await readBody(req, deadlineAt) : null;
    const keys = match.route.paramKeys[pathname] || [];
    const params = {};
    for (const k of keys) params[k] = pickParam(k, body, url.searchParams);
    let expiry;
    const timeout = new Promise((_, reject) => {
      expiry = setTimeout(() => reject(Object.assign(new Error("request deadline exceeded"), { http: 504 })), Math.max(1, deadlineAt - Date.now()));
    });
    let out;
    try {
      out = await Promise.race([match.route.handle(pathname, params), timeout]);
    } finally {
      clearTimeout(expiry);
    }
    const ms = Date.now() - started;
    if (!out.signal_status) out.signal_status = "ok";
    out.served_by = `plumbline-${match.route.service}`;
    out.latency_ms = ms;
    resultClass = out.signal_status === "ok" ? "ok" : out.signal_status === "not_served" ? "decline" : "error";
    stats.requests++;
    if (out.signal_status === "ok") stats.ok++;
    else if (out.signal_status === "not_served") stats.declines++;
    else stats.errors++;
    const bucket = (stats.by_path[pathname] ||= { ok: 0, error: 0, decline: 0 });
    bucket[out.signal_status === "ok" ? "ok" : out.signal_status === "not_served" ? "decline" : "error"]++;
    console.log(JSON.stringify({
      id: randomUUID(), ts: new Date().toISOString(), path: pathname, version: VERSION,
      result: resultClass, ms,
      ...Object.fromEntries(keys.map((k) => [`has_${k}`, params[k] != null])),
    }));
    json(200, out, { "x-miner-status": out.signal_status === "ok" ? "ok" : "unresolved" });
  } catch (e) {
    const ms = Date.now() - started;
    stats.requests++;
    stats.errors++;
    const bucket = (stats.by_path[pathname] ||= { ok: 0, error: 0, decline: 0 });
    bucket.error++;
    const httpCode = e?.http;
    console.log(JSON.stringify({ id: randomUUID(), ts: new Date().toISOString(), path: pathname, version: VERSION, result: "error", ms, error_code: httpCode === 400 ? "E_BAD_INPUT" : "E_UPSTREAM" }));
    if (httpCode === 400) {
      json(400, { signal_status: "error", error: e.message, path: pathname });
    } else {
      const passthrough = httpCode === 503 ? 503 : httpCode === 504 ? 504 : 500;
      json(passthrough, { signal_status: "error", error: String(e?.message || e).slice(0, 300), path: pathname });
    }
  }
}

server.listen(PORT, HOST, async () => {
  console.log(`plumb-services v${VERSION} listening on http://${HOST}:${PORT}`);
  try {
    await initSanctions({ background: true });
    console.log(JSON.stringify({ ts: new Date().toISOString(), svc: "sanctions", msg: "init complete, refresh running in background" }));
  } catch (e) {
    console.error(JSON.stringify({ ts: new Date().toISOString(), svc: "sanctions", warn: "init_failed", err: String(e?.message || e).slice(0, 120) }));
  }
});

for (const sig of ["SIGTERM", "SIGINT"]) {
  process.on(sig, () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
  });
}
