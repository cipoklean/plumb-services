// dns.mjs — DNS record and email-security lookups over DNS-over-HTTPS.
// Google Public DNS is tried first, Cloudflare second. A valid DNS answer is
// served with its records and status; only a transport failure is an error.

import { domainToASCII } from "node:url";
import { answered, badInput, fetchWithRetry, ttlCache, evidenceHash, upstreamError } from "./common.mjs";

const CACHE = ttlCache();
const CACHE_TTL_MS = 60_000;
let cacheEpoch = 0;

export const RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "SRV", "PTR"];
const RECORD_TYPE_SET = new Set(RECORD_TYPES);
const TYPE_NAMES = {
  1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
  28: "AAAA", 33: "SRV", 257: "CAA",
};
const STATUS_NAMES = {
  0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
};

export function normalizeName(raw, field = "name") {
  if (typeof raw !== "string" || !raw.trim()) throw badInput(`${field} is required: a DNS name such as example.com`);
  let s = raw.trim().toLowerCase().replace(/\.$/, "");
  const ascii = domainToASCII(s);
  if (ascii) s = ascii;
  if (!s || s.length > 253) throw badInput(`${field} must be a DNS name of at most 253 characters`);
  const labels = s.split(".");
  if (labels.some((label) => !label || label.length > 63 || !/^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/.test(label))) {
    throw badInput(`${field} is not a valid DNS name: ${raw.trim().slice(0, 80)}`);
  }
  return s;
}

export function normalizeType(raw, { email = false } = {}) {
  if (typeof raw !== "string" || !raw.trim()) {
    throw badInput(`record_type is required: one of ${RECORD_TYPES.join(", ")}`);
  }
  const requested = raw.trim().toUpperCase();
  if (email && (requested === "SPF" || requested === "DMARC")) {
    return { requested, type: "TXT", namePrefix: requested === "DMARC" ? "_dmarc." : "" };
  }
  if (!RECORD_TYPE_SET.has(requested)) {
    throw badInput(`unsupported record_type ${requested}; choose one of ${RECORD_TYPES.join(", ")}`);
  }
  return { requested, type: requested, namePrefix: "" };
}

function parseDoh(body, source) {
  if (!body || typeof body.Status !== "number") throw new Error(`${source} returned a response without a DNS Status`);
  const answers = Array.isArray(body.Answer)
    ? body.Answer.map((a) => ({
      name: String(a.name || "").replace(/\.$/, ""),
      type: TYPE_NAMES[a.type] || String(a.type ?? "UNKNOWN"),
      ttl: Number.isFinite(Number(a.TTL)) ? Number(a.TTL) : null,
      data: String(a.data ?? ""),
    }))
    : [];
  return {
    status: body.Status,
    status_name: STATUS_NAMES[body.Status] || `STATUS_${body.Status}`,
    answers,
    authoritative: Boolean(body.AA),
    truncated: Boolean(body.TC),
    source,
  };
}

async function queryDoh(url, headers, source, fetcher) {
  const res = await fetcher(url, { headers });
  if (!res || !res.ok) throw new Error(`${source} returned HTTP ${res?.status ?? "no response"}`);
  let body;
  try {
    body = await res.json();
  } catch {
    throw new Error(`${source} returned a non-JSON response`);
  }
  return parseDoh(body, source);
}

export async function resolveDns(name, type, { fetcher = fetchWithRetry } = {}) {
  const key = `${cacheEpoch}:${name}:${type}`;
  const hit = CACHE.get(key);
  if (hit) return hit;
  const google = `https://dns.google/resolve?${new URLSearchParams({ name, type, do: "1" })}`;
  const cloudflare = `https://cloudflare-dns.com/dns-query?${new URLSearchParams({ name, type })}`;
  let lastErr;
  for (const [url, headers, source] of [
    [google, { accept: "application/dns-json" }, "Google Public DNS"],
    [cloudflare, { accept: "application/dns-json" }, "Cloudflare DNS"],
  ]) {
    try {
      const out = await queryDoh(url, headers, source, fetcher);
      CACHE.set(key, out, CACHE_TTL_MS);
      return out;
    } catch (e) {
      lastErr = e;
    }
  }
  throw upstreamError(`both DNS-over-HTTPS sources are unavailable: ${String(lastErr?.message || lastErr).slice(0, 160)}`);
}

function recordSentence(out) {
  if (!out.answers.length) return "no records in the answer";
  const shown = out.answers.slice(0, 4).map((r) => `${r.type} ${r.data}`).join("; ");
  return `${out.answers.length} record${out.answers.length === 1 ? "" : "s"}: ${shown}${out.answers.length > 4 ? "; ..." : ""}`;
}

export async function lookupHandler(params, { fetcher = fetchWithRetry } = {}) {
  const name = normalizeName(params.name, "name");
  const { type } = normalizeType(params.record_type);
  const out = await resolveDns(name, type, { fetcher });
  const hasRecord = out.status === 0 && out.answers.length > 0;
  return answered({
    answer: hasRecord
      ? `${name} returned ${recordSentence(out)} for ${type} with DNS status ${out.status_name}, read from ${out.source}.`
      : `${name} returned no ${type} answer: DNS status ${out.status_name}.`,
    reason: hasRecord
      ? `At least one ${type} record was present in the DNS answer.`
      : `The DNS answer contained no record for ${type}.`,
    confidence: hasRecord ? 0.97 : 0.9,
    has_record: hasRecord,
    record_count: out.answers.length,
    records: out.answers,
    name,
    record_type: type,
    dns_status: out.status,
    dns_status_name: out.status_name,
    source: out.source,
    as_of: new Date().toISOString(),
    evidence_sha256: evidenceHash({ name, type, status: out.status, answers: out.answers.map((r) => [r.type, r.data]) }),
  });
}

export async function emailSecurityHandler(params, { fetcher = fetchWithRetry } = {}) {
  const domain = normalizeName(params.domain, "domain");
  const { requested, type, namePrefix } = normalizeType(params.record_type, { email: true });
  const name = normalizeName(`${namePrefix}${domain}`, "domain");
  const out = await resolveDns(name, type, { fetcher });
  const lookupOk = out.status === 0;
  return answered({
    answer: `${name} (${requested}) returned DNS status ${out.status_name}${out.answers.length ? ` with ${recordSentence(out)}` : " with no records in the answer"}, read from ${out.source}.`,
    reason: lookupOk
      ? "DNS Status was 0 (NOERROR)."
      : `DNS Status was ${out.status} (${out.status_name}), so the lookup did not resolve successfully.`,
    confidence: lookupOk ? 0.97 : 0.9,
    lookup_ok: lookupOk,
    has_record: lookupOk && out.answers.length > 0,
    record_count: out.answers.length,
    records: out.answers,
    domain,
    name,
    record_type: requested,
    dns_record_type: type,
    dns_status: out.status,
    dns_status_name: out.status_name,
    source: out.source,
    as_of: new Date().toISOString(),
    evidence_sha256: evidenceHash({ domain, requested, status: out.status, answers: out.answers.map((r) => [r.type, r.data]) }),
  });
}

export function dnsHealth() {
  return { upstreams: ["Google Public DNS", "Cloudflare DNS"], cache_ttl_sec: CACHE_TTL_MS / 1000, record_types: RECORD_TYPES };
}

export function _resetDnsCachesForTests() {
  cacheEpoch++;
}
