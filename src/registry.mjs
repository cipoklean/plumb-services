// registry.mjs — company registration status from GLEIF. A legal name is
// matched only when the register returns the same normalised name; an LEI is
// fetched directly. No match or an ambiguous name is an explained decline.

import { answered, decline, badInput, fetchWithRetry, ttlCache, evidenceHash, upstreamError } from "./common.mjs";

const CACHE = ttlCache();
const CACHE_TTL_MS = 300_000;
let cacheEpoch = 0;

export const COUNTRY_CODES = {
  AU: "AU", AUSTRALIA: "AU",
  US: "US", USA: "US", "UNITED STATES": "US", "UNITED STATES OF AMERICA": "US",
  GB: "GB", UK: "GB", "UNITED KINGDOM": "GB", "GREAT BRITAIN": "GB",
  DE: "DE", GERMANY: "DE",
  JP: "JP", JAPAN: "JP",
  CA: "CA", CANADA: "CA",
  FR: "FR", FRANCE: "FR",
  NZ: "NZ", "NEW ZEALAND": "NZ",
  SG: "SG", SINGAPORE: "SG",
  HK: "HK", "HONG KONG": "HK",
  IE: "IE", IRELAND: "IE",
  NL: "NL", NETHERLANDS: "NL",
  CH: "CH", SWITZERLAND: "CH",
  SE: "SE", SWEDEN: "SE",
  FI: "FI", FINLAND: "FI",
  IN: "IN", INDIA: "IN",
  ZA: "ZA", "SOUTH AFRICA": "ZA",
  BR: "BR", BRAZIL: "BR",
  MX: "MX", MEXICO: "MX",
};

export function normalizeJurisdiction(raw) {
  if (typeof raw !== "string" || !raw.trim()) throw badInput("jurisdiction is required: an ISO 3166-1 country code such as US, GB or AU, or a country name");
  const s = raw.trim().toUpperCase().replace(/\s+/g, " ");
  const code = /^([A-Z]{2})(?:-([A-Z0-9]{1,3}))?$/.exec(s);
  const country = COUNTRY_CODES[s] || code?.[1] || null;
  if (!country) throw badInput(`unsupported jurisdiction ${raw.trim().slice(0, 40)}; use a two-letter ISO country code such as US, GB, AU, DE, JP or a country name`);
  const subdivision = code?.[2] ? s : null;
  return { country, jurisdiction: subdivision || country };
}

export function normalizeCompany(raw) {
  if (typeof raw !== "string" || !raw.trim()) throw badInput("company is required: a legal name such as Apple Inc. or a 20-character LEI");
  const s = raw.trim().replace(/\s+/g, " ");
  if (s.length < 2 || s.length > 200) throw badInput("company must be between 2 and 200 characters");
  if (/[\u0000-\u001f\u007f]/.test(s)) throw badInput("company contains control characters");
  const compact = s.replace(/\s+/g, "").toUpperCase();
  return { company: s, lei: /^[A-Z0-9]{20}$/.test(compact) ? compact : null };
}

const LEGAL_FORM_WORDS = new Map([
  ["ag", "aktiengesellschaft"],
  ["inc", "incorporated"],
  ["ltd", "limited"],
  ["corp", "corporation"],
  ["co", "company"],
  ["plc", "public limited company"],
  ["gmbh", "gesellschaft mit beschrankter haftung"],
  ["sa", "societe anonyme"],
  ["nv", "naamloze vennootschap"],
  ["bv", "besloten vennootschap"],
]);

function normalizeLegalName(name) {
  const words = String(name || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim().split(/\s+/).filter(Boolean);
  return words.map((w) => LEGAL_FORM_WORDS.get(w) || w).join(" ");
}

function firstText(...values) {
  for (const v of values) if (typeof v === "string" && v.trim()) return v.trim();
  return null;
}

function mapRecord(row) {
  const a = row?.attributes || {};
  const e = a.entity || {};
  const reg = a.registration || {};
  const addr = e.legalAddress || {};
  const lei = firstText(a.lei, row?.id);
  const status = firstText(e.status);
  const address = [
    ...(Array.isArray(addr.addressLines) ? addr.addressLines : []),
    addr.city, addr.region, addr.postalCode, addr.country,
  ].filter(Boolean).join(", ") || null;
  return {
    lei,
    legal_name: firstText(e.legalName?.name),
    registration_id: firstText(e.registeredAs, lei),
    active: status === "ACTIVE",
    entity_status: status,
    jurisdiction: firstText(e.jurisdiction, addr.country),
    country: firstText(addr.country),
    registered_address: address,
    incorporated: firstText(e.creationDate, reg.initialRegistrationDate),
    incorporated_basis: e.creationDate ? "GLEIF entity creation date" : reg.initialRegistrationDate ? "GLEIF initial LEI registration date" : null,
    registration_status: firstText(reg.status),
    last_update: firstText(reg.lastUpdateDate),
    source: "GLEIF LEI records",
  };
}

function expandLegalName(name) {
  return name.replace(/\b(ag|inc|ltd|corp|co|plc|gmbh|sa|nv|bv)\b\.?/gi, (m, word) => {
    const full = LEGAL_FORM_WORDS.get(word.toLowerCase());
    return full ? full.replace(/\b\w/g, (c) => c.toUpperCase()) : m;
  });
}

function pickRecord(rows, company) {
  const target = normalizeLegalName(company);
  const scored = rows.map((row) => ({ row, mapped: mapRecord(row) }));
  const exact = scored.filter((x) => normalizeLegalName(x.mapped.legal_name) === target);
  if (exact.length) return { ...(exact.find((x) => x.mapped.active) || exact[0]), exact: true };
  if (scored.length === 1) return { ...scored[0], exact: false };
  return null;
}

async function readGleif(url, fetcher) {
  let res;
  try {
    res = await fetcher(url, { headers: { accept: "application/vnd.api+json" } });
  } catch (e) {
    throw upstreamError(`GLEIF is unavailable: ${String(e?.message || e).slice(0, 120)}`);
  }
  if (res?.status === 404) return { rows: [], notFound: true };
  if (!res || !res.ok) throw upstreamError(`GLEIF returned HTTP ${res?.status ?? "no response"}`);
  let body;
  try {
    body = await res.json();
  } catch {
    throw upstreamError("GLEIF returned a non-JSON response");
  }
  const data = body?.data;
  const rows = Array.isArray(data) ? data : data ? [data] : [];
  return { rows, total: Number(body?.meta?.pagination?.total ?? rows.length) };
}

export async function lookupCompany(params, { fetcher = fetchWithRetry } = {}) {
  const { company, lei } = normalizeCompany(params.company);
  const jur = normalizeJurisdiction(params.jurisdiction);
  const key = `${cacheEpoch}:${company.toLowerCase()}:${jur.country}:${jur.jurisdiction}`;
  const hit = CACHE.get(key);
  if (hit) return hit;

  const queries = lei ? [company] : [...new Set([company, expandLegalName(company)])];
  let picked = null;
  let result = { rows: [] };
  for (const query of queries) {
    const url = lei
      ? `https://api.gleif.org/api/v1/lei-records/${encodeURIComponent(lei)}`
      : `https://api.gleif.org/api/v1/lei-records?${new URLSearchParams({
        "filter[entity.legalName]": query,
        "filter[entity.legalAddress.country]": jur.country,
        "page[size]": "10",
      })}`;
    result = await readGleif(url, fetcher);
    picked = pickRecord(result.rows, query);
    if (picked) break;
  }

  if (!picked) {
    const why = result.rows.length
      ? `GLEIF returned ${result.rows.length} record${result.rows.length === 1 ? "" : "s"} for "${company}" in ${jur.country}, but none matched the full legal name exactly; use the full registered name or an LEI`
      : `GLEIF returned no company record for "${company}" in ${jur.country}`;
    const out = decline({
      answer: `No corporate-registry record was found: ${why}.`,
      reason: why,
      legal_name: null,
      registration_id: null,
      active: null,
      entity_status: null,
      jurisdiction: null,
      registered_address: null,
      incorporated: null,
      lei: null,
      confidence: 0,
      source: "GLEIF LEI records",
      as_of: new Date().toISOString(),
    });
    CACHE.set(key, out, CACHE_TTL_MS);
    return out;
  }

  const m = picked.mapped;
  const out = answered({
    answer: m.active
      ? `${m.legal_name} (${m.registration_id || m.lei}) is active in the GLEIF register, jurisdiction ${m.jurisdiction || jur.country}, as read on ${new Date().toISOString().slice(0, 10)}.`
      : `${m.legal_name} (${m.registration_id || m.lei}) is not active in the GLEIF register: entity status ${m.entity_status || "unknown"}, jurisdiction ${m.jurisdiction || jur.country}.`,
    reason: picked.exact
      ? "The GLEIF record's legal name matched the requested company exactly after normalisation."
      : "GLEIF returned a single record for the requested name and country.",
    confidence: picked.exact ? 0.95 : 0.8,
    legal_name: m.legal_name,
    registration_id: m.registration_id,
    active: m.active,
    entity_status: m.entity_status,
    jurisdiction: m.jurisdiction,
    requested_jurisdiction: jur.jurisdiction,
    country: m.country,
    registered_address: m.registered_address,
    incorporated: m.incorporated,
    incorporated_basis: m.incorporated_basis,
    registration_status: m.registration_status,
    lei: m.lei,
    last_update: m.last_update,
    source: m.source,
    as_of: new Date().toISOString(),
    evidence_sha256: evidenceHash({ lei: m.lei, legal_name: m.legal_name, status: m.entity_status, jurisdiction: m.jurisdiction, address: m.registered_address }),
  });
  CACHE.set(key, out, CACHE_TTL_MS);
  return out;
}

export function registryHealth() {
  return { upstream: "GLEIF LEI records", cache_ttl_sec: CACHE_TTL_MS / 1000 };
}

export function _resetRegistryCachesForTests() {
  cacheEpoch++;
}
