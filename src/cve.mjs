// cve.mjs — CVSS base scores from NVD and MITRE CVE services in parallel,
// with a strict selection order and honest disclosure of what was scored.

import { fetchWithRetry, ttlCache, answered, decline, upstreamError, badInput, evidenceHash } from "./common.mjs";

const CVE_RE = /(?:^|[^\w])CVE-(\d{4})-(\d{4,19})(?![\d-])/i;
const cache = ttlCache();
const CACHE_OK_MS = 6 * 3600_000;
const CACHE_DECLINE_MS = 15 * 60_000;

// NVD without a key allows 5 requests per 30s. A simple spacing queue.
// sliding window: NVD allows 5 requests per 30s unauthenticated. Slots are
// reserved synchronously inside the event loop turn that asks for them, so
// concurrent callers can never oversubscribe; a caller beyond the window
// waits for the oldest slot to expire. Retries consume their own slot.
const NVD_WINDOW_MS = 30_000;
const NVD_MAX_PER_WINDOW = 5;
const nvdSlots = [];
function reserveNvdSlot() {
  const now = Date.now();
  while (nvdSlots.length && now - nvdSlots[0] >= NVD_WINDOW_MS) nvdSlots.shift();
  if (nvdSlots.length < NVD_MAX_PER_WINDOW) {
    nvdSlots.push(now);
    return 0;
  }
  return nvdSlots[0] + NVD_WINDOW_MS - now;
}
async function nvdThrottle() {
  for (;;) {
    const wait = reserveNvdSlot();
    if (wait <= 0) return;
    await new Promise((r) => setTimeout(r, wait + 5));
  }
}

export function extractCveId(input) {
  if (input == null || typeof input !== "string" || !input.trim()) {
    throw badInput("missing required parameter: cve_id");
  }
  const m = input.match(CVE_RE);
  if (!m) throw badInput(`no CVE identifier (CVE-YYYY-NNNN+) found in the input`);
  return `CVE-${m[1]}-${m[2]}`.toUpperCase();
}

function flatMetrics(metricsArr) {
  const out = [];
  for (const block of metricsArr || []) {
    for (const [key, entries] of Object.entries(block)) {
      if (!/^cvssMetric/i.test(key)) continue;
      for (const e of entries || []) {
        out.push(e);
      }
    }
  }
  return out;
}

// Normalise one NVD cvssMetric entry.
function nvdEntry(e) {
  const d = e.cvssData || {};
  return {
    version: d.version,
    score: d.baseScore,
    severity: e.baseSeverity || d.baseSeverity || null,
    vector: d.vectorString || null,
    type: e.type || null, // Primary | Secondary
    source: e.source || null,
    origin: "nvd",
  };
}

// MITRE CNA/ADP metrics look like { cvssV3_1: {baseScore, baseSeverity, vectorString}, ... }
function mitreEntries(container) {
  const out = [];
  for (const m of container?.metrics || []) {
    for (const [key, v] of Object.entries(m)) {
      if (!/^cvssV/i.test(key) || !v) continue;
      const version = key.replace(/^cvssV/i, "").replaceAll("_", ".");
      out.push({
        version,
        score: v.baseScore,
        severity: v.baseSeverity || null,
        vector: v.vectorString || null,
        type: "Primary",
        source: container?.providerMetadata?.shortName || "cna",
        origin: "mitre",
      });
    }
  }
  return out;
}

function rankKey(e) {
  // selection order: NVD Primary v3.1, NVD Primary v3.0, CNA v3.1, CNA v3.0,
  // CISA-ADP v3.x, other v3.x, then (only when no v3 exists) v4.0, then v2.
  const ver = String(e.version || "");
  const is31 = ver.startsWith("3.1");
  const is30 = ver.startsWith("3.0");
  const is3x = ver.startsWith("3.");
  const is4 = ver.startsWith("4");
  const is2 = ver === "2.0" || ver === "2";
  const primaryNvd = e.origin === "nvd" && e.type === "Primary";
  const cna = e.origin === "mitre" && !/cisa/i.test(e.source || "");
  const cisa = /cisa/i.test(e.source || "");
  if (primaryNvd && is31) return 1;
  if (primaryNvd && is30) return 2;
  if (cna && is31) return 3;
  if (cna && is30) return 4;
  if (cisa && is3x) return 5;
  if (is3x) return 6;
  if (is4) return 7;
  if (is2) return 8;
  return 9;
}

function pickScore(entries) {
  const valid = entries.filter((e) => Number.isFinite(e.score));
  if (!valid.length) return { pick: null, hasV3: false };
  const hasV3 = valid.some((e) => String(e.version).startsWith("3."));
  const pool = hasV3 ? valid.filter((e) => String(e.version).startsWith("3.")) : valid.filter((e) => String(e.version).startsWith("4"));
  const finalPool = pool.length ? pool : valid;
  const sorted = [...finalPool].sort((a, b) => rankKey(a) - rankKey(b));
  return { pick: sorted[0], hasV3 };
}

async function fetchNvd(cveId, fxFetch) {
  await nvdThrottle();
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`;
  const res = await fxFetch(url);
  if (!res.ok) throw new Error(`nvd HTTP ${res.status}`);
  const j = await res.json();
  const vuln = j?.vulnerabilities?.[0]?.cve;
  if (!vuln) return { status: "not_found" };
  return {
    status: "ok",
    metrics: flatMetrics(vuln.metrics ? [vuln.metrics] : []).map(nvdEntry),
    descriptions: vuln.descriptions || [],
    published: vuln.published || null,
    vulnStatus: vuln.vulnStatus || null,
    references: vuln.references || [],
  };
}

async function fetchMitre(cveId, fxFetch) {
  const url = `https://cveawg.mitre.org/api/cve/${encodeURIComponent(cveId)}`;
  const res = await fxFetch(url);
  if (res.status === 404) return { status: "not_found" };
  if (!res.ok) throw new Error(`mitre HTTP ${res.status}`);
  const j = await res.json();
  const cna = j?.containers?.cna;
  const state = cna?.state || j?.cveMetadata?.state || null;
  const metrics = [...mitreEntries(cna)];
  for (const adp of j?.containers?.adp || []) {
    metrics.push(...mitreEntries(adp));
  }
  return {
    status: "ok",
    state,
    metrics,
    descriptions: cna?.descriptions || [],
    published: j?.cveMetadata?.datePublished ? String(j.cveMetadata.datePublished).slice(0, 10) : null,
  };
}

function englishDesc(descriptions) {
  const d = (descriptions || []).find((x) => x.lang === "en") || descriptions?.[0];
  return d?.value ? d.value.slice(0, 300) : null;
}

let kevCache = { at: 0, ids: null };
async function kevFeed(fxFetch) {
  if (kevCache.ids && Date.now() - kevCache.at < CACHE_OK_MS) return kevCache.ids;
  const url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
  const res = await fxFetch(url, { timeoutMs: 2000 });
  if (!res.ok) throw new Error(`kev HTTP ${res.status}`);
  const j = await res.json();
  const ids = new Set((j?.vulnerabilities || []).map((v) => v.cveID));
  kevCache = { at: Date.now(), ids };
  return ids;
}

async function fetchKev(cveId, fxFetch) {
  try {
    const ids = await kevFeed(fxFetch);
    return ids.has(cveId);
  } catch {
    return null;
  }
}

async function fetchEpss(cveId, fxFetch) {
  try {
    const url = `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cveId)}`;
    const res = await fxFetch(url, { timeoutMs: 2000 });
    if (!res.ok) return null;
    const j = await res.json();
    const v = Number(j?.data?.[0]?.epss);
    return Number.isFinite(v) ? v : null;
  } catch {
    return null;
  }
}

export async function lookupCve(input, { fxFetch = fetchWithRetry } = {}) {
  const cveId = extractCveId(input);
  const cacheKey = `cve:${cveId}`;
  const hit = cache.get(cacheKey);
  if (hit) return hit;

  const result = await lookupUncached(cveId, fxFetch);
  const degraded = result.degraded_sources?.length > 0;
  cache.set(cacheKey, result, result.signal_status === "ok" ? (degraded ? 10 * 60_000 : CACHE_OK_MS) : CACHE_DECLINE_MS);
  return result;
}

async function lookupUncached(cveId, fxFetch) {
  // fire both in parallel; cap how long we wait on NVD when MITRE already has a v3
  const mitreP = fetchMitre(cveId, fxFetch).then((r) => ({ ok: true, r })).catch((e) => ({ ok: false, e }));
  const nvdP = fetchNvd(cveId, fxFetch).then((r) => ({ ok: true, r })).catch((e) => ({ ok: false, e }));
  // enrichment starts alongside the main fetches, never in series after them
  const enrichP = Promise.race([
    Promise.all([fetchKev(cveId, fxFetch), fetchEpss(cveId, fxFetch)]),
    new Promise((resolve) => setTimeout(() => resolve([null, null]), 2000)),
  ]);

  const mitre = await mitreP;
  let nvd;
  if (mitre.ok && mitre.r.status === "ok" && mitre.r.metrics.some((m) => String(m.version).startsWith("3."))) {
    // MITRE already has a v3 — do not wait more than 6s for NVD
    nvd = await Promise.race([
      nvdP,
      new Promise((resolve) => setTimeout(() => resolve({ ok: false, e: new Error("nvd wait cap (mitre v3 already present)") }), 6000)),
    ]);
  } else {
    nvd = await nvdP;
  }

  const nvdCapped = !nvd.ok && /wait cap/.test(String(nvd.e?.message || ""));
  const nvdDown = !nvd.ok && !nvdCapped;
  const mitreDown = !mitre.ok;
  if ((nvdDown || nvdCapped) && mitreDown) {
    throw upstreamError(`both NVD and MITRE are unavailable — no CVSS score for ${cveId} can be given`);
  }

  const entries = [];
  let published = null;
  let description = null;
  let rejectedOrReserved = false;
  const downNote = nvdDown ? "NVD was unavailable" : mitreDown ? "MITRE was unavailable" : nvdCapped ? "the rate-limited NVD queue was not waited on because MITRE already carried a v3 score" : null;

  if (mitre.ok && mitre.r.status === "ok") {
    entries.push(...mitre.r.metrics);
    published = published || mitre.r.published;
    description = description || englishDesc(mitre.r.descriptions);
    if (/reject/i.test(mitre.r.state || "")) rejectedOrReserved = "rejected";
    else if (/reserved/i.test(mitre.r.state || "")) rejectedOrReserved = "reserved";
  }
  if (nvd.ok && nvd.r.status === "ok") {
    entries.push(...nvd.r.metrics);
    published = published || (nvd.r.published ? nvd.r.published.slice(0, 10) : null);
    description = description || englishDesc(nvd.r.descriptions);
    if (/reject/i.test(nvd.r.vulnStatus || "")) rejectedOrReserved = "rejected";
  }

  const foundSomewhere = (mitre.ok && mitre.r.status === "ok") || (nvd.ok && nvd.r.status === "ok");
  if (!foundSomewhere) {
    return decline({
      answer: `${cveId} is not a published CVE known to NVD or MITRE, so no CVSS score exists for it.`,
      reason: "cve id not found in either source",
      cve_id: cveId,
      cvss_score: null,
      confidence: 0,
    });
  }
  if (rejectedOrReserved) {
    return decline({
      answer: `${cveId} is ${rejectedOrReserved} in the CVE programme, so no CVSS score is published for it.`,
      reason: `cve state: ${rejectedOrReserved}`,
      cve_id: cveId,
      cvss_score: null,
      confidence: 0,
    });
  }
  const { pick, hasV3 } = pickScore(entries);
  if (!pick) {
    return decline({
      answer: `${cveId} is published but carries no CVSS base score in NVD or MITRE, so no score is returned.`,
      reason: "no cvss metric present",
      cve_id: cveId,
      cvss_score: null,
      confidence: 0,
    });
  }

  // cross-check agreement when both sources scored the same version
  // agreement across ORIGINS for the picked version: null when only one
  // source carries it at all
  const sameVersion = entries.filter((e) => String(e.version) === String(pick.version));
  const byOrigin = new Map();
  for (const e of sameVersion) {
    if (!byOrigin.has(e.origin)) byOrigin.set(e.origin, new Set());
    byOrigin.get(e.origin).add(e.score);
  }
  const sourcesAgree = byOrigin.size < 2
    ? null
    : new Set(sameVersion.map((e) => e.score)).size <= 1;

  const [kev, epss] = await enrichP;

  const when = new Date().toISOString().slice(0, 10);
  const others = entries.filter((e) => e !== pick).map((e) => ({ version: e.version, score: e.score, severity: e.severity, source: e.origin === "nvd" ? "NVD" : e.source || "MITRE" })).slice(0, 8);
  const noV3Note = !hasV3 ? "no v3 score is published for this CVE; " : "";
  const downClause = downNote
    ? ` (${downNote.toLowerCase()}, so this answer comes from ${nvdDown || nvdCapped ? "the MITRE record" : "NVD"} only)`
    : "";
  const answer = `As of ${when}, ${cveId} has a CVSS v${pick.version} base score of ${pick.score} (${(pick.severity || severityOf(pick.score)).toLowerCase()})${pick.vector ? `, vector ${pick.vector}` : ""}${downClause}; ${noV3Note}scored from ${pick.origin === "nvd" ? "the NVD" : "the MITRE CVE record"}.`;
  let confidence = 0.95;
  if (!hasV3) confidence = 0.7;
  else if (nvdDown || mitreDown) confidence = 0.85;
  else if (nvdCapped) confidence = 0.9;
  if (sourcesAgree === false) confidence = Math.min(confidence, 0.8);

  const out = {
    answer,
    confidence,
    cve_id: cveId,
    cvss_score: pick.score,
    cvss_version: `v${pick.version}`,
    severity: (pick.severity || severityOf(pick.score)).toUpperCase(),
    vector: pick.vector,
    score_source: pick.origin === "nvd" ? "NVD" : `MITRE (${pick.source || "CNA"})`,
    published,
    description,
    other_scores: others,
    sources_agree: sourcesAgree,
    known_exploited: kev,
    epss,
    degraded_sources: nvdDown || nvdCapped ? ["nvd"] : mitreDown ? ["mitre"] : [],
    notice: "This product uses the NVD API but is not endorsed or certified by the NVD.",
    reason: `Score selected by the published precedence (NVD Primary, CNA, CISA-ADP) from live NVD/MITRE records. A screening score, not an exploitability proof.`,
    as_of: new Date().toISOString(),
  };
  out.evidence_sha256 = evidenceHash({ cve_id: cveId, score: pick.score, version: pick.version, vector: pick.vector, published });
  return answered(out);
}

function severityOf(score) {
  if (score >= 9) return "CRITICAL";
  if (score >= 7) return "HIGH";
  if (score >= 4) return "MEDIUM";
  if (score > 0) return "LOW";
  return "NONE";
}

export function _resetKevCacheForTests() {
  kevCache = { at: 0, ids: null };
}

export function cveHealth() {
  return { upstreams: ["nvd", "mitre", "cisa_kev", "first_epss"], cache: "6h answers, 15m declines" };
}

export const _internals = { extractCveId, pickScore, rankKey, severityOf, flatMetrics };

export function _clearCveCacheForTests() {
  // ttlCache entries expire by timestamp; overwrite with instant-expiry tombstones
  cache.set("__flush__", null, 1);
}
