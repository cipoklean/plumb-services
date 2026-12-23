// sanctions.mjs — consolidated sanctions screening across OFAC SDN, OFAC
// Consolidated, UN, EU and UK lists. Lists refresh every 6h with atomic
// per-list swap, on-disk snapshots for fast restart, a 20% count-drop guard,
// and fail-closed behaviour when OFAC SDN is missing or older than 48h.

import { readFile, writeFile, mkdir } from "node:fs/promises";
import { fetchWithRetry, answered, decline, upstreamError, badInput, evidenceHash } from "./common.mjs";
import {
  normalizeName, tokensOf, sortedTokenString, csvStreamParser,
  parseOfacPrimaryRow, parseOfacAltRow, extractWallets, extractImo,
  parseUnXml, matchNameAgainst, looksLikeAddress, imoQuery, addressEquals, primeHistogram,
} from "./sanctions-core.mjs";

const REFRESH_MS = 6 * 3600_000;
const SDN_MAX_AGE_MS = 48 * 3600_000;
const DROP_GUARD = 0.2;
const DATA_DIR = new URL("../data/", import.meta.url).pathname;

// entry shape kept in memory (compact):
// { id, name, aliases[], type, programs[], list, remarks, wallets[], imo[] }
const store = {
  ofac_sdn: null, ofac_cons: null, un: null, eu: null, uk: null,
};
let storeGeneration = 0;
const queryCache = new Map();
const QUERY_CACHE_MS = 5 * 60_000;
const LIST_LABELS = {
  ofac_sdn: "OFAC SDN",
  ofac_cons: "OFAC Consolidated",
  un: "UN",
  eu: "EU",
  uk: "UK",
};

// ---- list loaders ------------------------------------------------------------

async function streamText(res, onChunk) {
  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8");
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    onChunk(decoder.decode(value, { stream: true }));
  }
  onChunk(decoder.decode());
}

async function fetchText(url, fxFetch, timeoutMs = 120000) {
  const res = await fxFetch(url, { timeoutMs });
  if (!res.ok) throw new Error(`${url} HTTP ${res.status}`);
  return res;
}

function buildOfacEntries(primRows, altRows, comments) {
  const entries = new Map();
  for (const r of primRows) {
    entries.set(r.id, {
      id: r.id, name: r.name, aliases: [], type: mapOfacType(r.type),
      programs: r.programs,
      // remarks are built AFTER the comments concatenation below
      remarks: "",
      wallets: [],
      imo: [],
      _rawRemarks: r.remarks,
    });
  }
  for (const a of altRows) {
    const e = entries.get(a.entryId);
    if (e && a.name) e.aliases.push(a.name);
  }
  // SDN.CSV remarks are capped at 1000 chars and SDN_COMMENTS.CSV continues
  // them mid-text — concatenate with NO separator, THEN extract, then truncate
  if (comments) {
    for (const [id, rows] of Object.entries(comments)) {
      const e = entries.get(id);
      if (e) e._rawRemarks = (e._rawRemarks || "") + rows.join("");
    }
  }
  for (const e of entries.values()) {
    const full = e._rawRemarks || "";
    e.wallets = extractWallets(full);
    e.imo = extractImo(full);
    e.remarks = full.slice(0, 800);
    delete e._rawRemarks;
  }
  return [...entries.values()];
}

function mapOfacType(t) {
  const x = (t || "").toLowerCase();
  if (x === "individual") return "individual";
  if (x === "vessel") return "vessel";
  if (x === "aircraft") return "aircraft";
  return "entity";
}

async function loadOfacList(baseName, primUrl, altUrl, commentsUrl, fxFetch) {
  const primRows = [];
  const altRows = [];
  let comments = null;
  {
    const res = await fetchText(primUrl, fxFetch);
    const parser = csvStreamParser(",", (row) => {
      const r = parseOfacPrimaryRow(row);
      if (r) primRows.push(r);
    });
    await streamText(res, (c) => parser.push(c));
    parser.flush();
  }
  {
    const res = await fetchText(altUrl, fxFetch);
    const parser = csvStreamParser(",", (row) => {
      const a = parseOfacAltRow(row);
      if (a) altRows.push(a);
    });
    await streamText(res, (c) => parser.push(c));
    parser.flush();
  }
  if (commentsUrl) {
    try {
      const res = await fxFetch(commentsUrl, { timeoutMs: 60000 });
      if (res.ok) {
        comments = {};
        const parser = csvStreamParser(",", (row) => {
          const id = row[0]?.trim();
          if (id && /^\d+$/.test(id)) {
            const text = row.slice(1).join(",");
            (comments[id] ||= []).push(text);
          }
        });
        await streamText(res, (c) => parser.push(c));
        parser.flush();
      }
    } catch { /* comments are best-effort overflow */ }
  }
  return buildOfacEntries(primRows, altRows, comments);
}

async function loadUn(fxFetch) {
  const res = await fetchText("https://scsanctions.un.org/resources/xml/en/consolidated.xml", fxFetch, 60000);
  const xml = await res.text();
  return parseUnXml(xml).map((e) => ({ ...e, wallets: [], imo: extractImo(e.remarks) }));
}

export async function loadEu(fxFetch) {
  const res = await fetchText("https://webgate.ec.europa.eu/fsd/fsf/public/files/csvFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw", fxFetch, 180000);
  const entries = new Map();
  let header = null;
  let idx = null;
  let generationDate = null;
  const parser = csvStreamParser(";", (row) => {
    if (!header) {
      if (row.length > 10) {
        header = row;
        const col = (name) => header.indexOf(name);
        idx = {
          gen: col("fileGenerationDate"),
          id: col("Entity_LogicalId"),
          ref: col("Entity_EU_ReferenceNumber"),
          type: col("Entity_SubjectType"),
          program: col("Entity_Regulation_Programme"),
          whole: col("NameAlias_WholeName"),
          first: col("NameAlias_FirstName"),
          middle: col("NameAlias_MiddleName"),
          last: col("NameAlias_LastName"),
          remark: col("Entity_Remark"),
          aliasLogical: col("NameAlias_LogicalId"),
        };
      }
      return;
    }
    if (!generationDate && idx.gen >= 0 && row[idx.gen]) generationDate = row[idx.gen];
    const id = row[idx.id];
    if (!id) return;
    let e = entries.get(id);
    if (!e) {
      e = {
        id: row[idx.ref] || `eu-${id}`,
        name: "",
        aliases: [],
        type: row[idx.type] === "P" ? "individual" : "entity",
        programs: row[idx.program] ? [row[idx.program]] : [],
        remarks: (row[idx.remark] || "").slice(0, 400),
        wallets: extractWallets(row[idx.remark] || ""),
        imo: extractImo(row[idx.remark] || ""),
        _seen: new Set(),
      };
      entries.set(id, e);
    }
    const whole = row[idx.whole]?.trim();
    const parts = [row[idx.first], row[idx.middle], row[idx.last]].map((x) => x?.trim()).filter(Boolean).join(" ");
    const aliasName = whole || parts;
    const key = row[idx.aliasLogical] || aliasName;
    if (aliasName && !e._seen.has(key)) {
      e._seen.add(key);
      if (!e.name) e.name = aliasName;
      else e.aliases.push(aliasName);
      // prefer a latin-script display name over a cyrillic/greek one
      const latin = (x) => ((x.match(/[a-zA-Z]/g) || []).length / Math.max(1, x.length)) > 0.5;
      if (!latin(e.name) && latin(aliasName) && e.name !== aliasName) {
        e.aliases = [e.name, ...e.aliases.filter((a) => a !== aliasName)];
        e.name = aliasName;
      }
    }
  });
  await streamText(res, (c) => parser.push(c));
  parser.flush();
  const out = [...entries.values()].filter((e) => e.name);
  for (const e of out) delete e._seen;
  out.generationDate = generationDate;
  return out;
}

async function loadUk(fxFetch) {
  const res = await fetchText("https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv", fxFetch, 180000);
  const groups = new Map();
  let header = null;
  let idx = null;
  let line0 = true;
  let preamble = null;
  const parser = csvStreamParser(",", (row) => {
    if (line0) {
      line0 = false;
      const pre = row.join(" ").trim();
      if (/^Report Date:/i.test(pre)) preamble = pre;
      return;
    }
    if (!header) {
      if (row.length > 10 && row.includes("OFSI Group ID")) {
        header = row;
        const col = (name) => header.indexOf(name);
        idx = {
          group: col("Unique ID"),
          uniq: col("Unique ID"),
          names: [col("Name 1"), col("Name 2"), col("Name 3"), col("Name 4"), col("Name 5"), col("Name 6")],
          nameType: col("Name type"),
          regime: col("Regime Name"),
          desigType: col("Designation Type"),
          gender: col("Gender"),
          imo: col("IMO number"),
          other: col("Other Information"),
        };
      }
      return;
    }
    const gid = row[idx.group]?.trim();
    if (!gid) return;
    let g = groups.get(gid);
    if (!g) {
      g = {
        id: row[idx.uniq]?.trim() || `uk-${gid}`,
        name: "",
        aliases: [],
        type: { individual: "individual", entity: "entity", ship: "vessel" }[(row[idx.desigType] || "").trim().toLowerCase()] || "entity",
        programs: row[idx.regime] ? [row[idx.regime].trim()] : [],
        remarks: (row[idx.other] || "").slice(0, 400),
        wallets: extractWallets(row[idx.other] || ""),
        imo: row[idx.imo] ? [row[idx.imo].trim()] : extractImo(row[idx.other] || ""),
        _seen: new Set(),
      };
      groups.set(gid, g);
    }
    const parts = idx.names.map((c) => (row[c] || "").trim()).filter(Boolean);
    const full = parts.join(" ");
    if (full && !g._seen.has(full)) {
      g._seen.add(full);
      const isAlias = /alias/i.test(row[idx.nameType] || "");
      if (!g.name && !isAlias) g.name = full;
      else if (!g.name) g.aliases.unshift(full);
      else g.aliases.push(full);
    }
  });
  await streamText(res, (c) => parser.push(c));
  parser.flush();
  const out = [...groups.values()].filter((e) => e.name || e.aliases.length);
  for (const e of out) {
    if (!e.name) e.name = e.aliases.shift();
    delete e._seen;
  }
  out.generationDate = preamble;
  return out;
}

const LOADERS = {
  ofac_sdn: {
    label: "OFAC SDN",
    url: "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV",
    load: (fx) => loadOfacList("sdn",
      "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV",
      "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/ALT.CSV",
      "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN_COMMENTS.CSV", fx),
  },
  ofac_cons: {
    label: "OFAC Consolidated",
    url: "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/CONS_PRIM.CSV",
    load: (fx) => loadOfacList("cons",
      "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/CONS_PRIM.CSV",
      "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/CONS_ALT.CSV",
      null, fx),
  },
  un: { label: "UN", url: "https://scsanctions.un.org/resources/xml/en/consolidated.xml", load: loadUn },
  eu: { label: "EU", url: "https://webgate.ec.europa.eu/fsd/fsf/public/files/csvFullSanctionsList_1_1/content", load: loadEu },
  uk: { label: "UK", url: "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv", load: loadUk },
};

// ---- storage / refresh --------------------------------------------------------

function precompute(entries) {
  for (const e of entries) {
    e.forms = [];
    const allNames = [e.name, ...e.aliases].filter(Boolean);
    for (const raw of allNames) {
      const entity = e.type !== "individual";
      const norm = normalizeName(raw, { entity });
      if (!norm) continue;
      const tokens = tokensOf(norm);
      const sortedStr = sortedTokenString(tokens);
      e.forms.push({ raw, norm, tokens, sortedStr, len: sortedStr.length, tokenSet: new Set(tokens) });
    }
  }
  primeHistogram(entries.flatMap((e) => e.forms.map((f) => f.tokens)));
  return entries;
}

async function snapshotPath(key) {
  return `${DATA_DIR}${key}.json`;
}

async function saveSnapshot(key, data) {
  try {
    await mkdir(DATA_DIR, { recursive: true });
    await writeFile(await snapshotPath(key), JSON.stringify(data));
  } catch (e) {
    console.error(JSON.stringify({ ts: new Date().toISOString(), svc: "sanctions", warn: "snapshot_write_failed", list: key }));
  }
}

async function loadSnapshot(key) {
  try {
    const raw = await readFile(await snapshotPath(key), "utf8");
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

// minimum entries for a FIRST load as well (no previous list to compare)
export const MIN_COUNTS = { ofac_sdn: 15000, ofac_cons: 300, un: 700, eu: 4000, uk: 5000 };
const MIN_WALLETS_SDN = 900;

export async function refreshList(key, { fxFetch = fetchWithRetry } = {}) {
  const loader = LOADERS[key];
  const entries = await loader.load(fxFetch);
  const count = entries.length;
  const prev = store[key];
  if (count < (MIN_COUNTS[key] || 0)) {
    console.error(JSON.stringify({ ts: new Date().toISOString(), svc: "sanctions", warn: "min_count_guard", list: key, count, min: MIN_COUNTS[key] }));
    return { key, kept_previous: Boolean(prev), count: prev?.count ?? 0, rejected: true };
  }
  if (key === "ofac_sdn") {
    const walletCount = new Set(entries.flatMap((e) => (e.wallets || []).map((w) => w.address.toLowerCase()))).size;
    if (walletCount < MIN_WALLETS_SDN) {
      console.error(JSON.stringify({ ts: new Date().toISOString(), svc: "sanctions", warn: "wallet_count_guard", count: walletCount, min: MIN_WALLETS_SDN }));
      return { key, kept_previous: Boolean(prev), count: prev?.count ?? 0, rejected: true };
    }
  }
  if (prev && count < prev.count * (1 - DROP_GUARD)) {
    console.error(JSON.stringify({ ts: new Date().toISOString(), svc: "sanctions", warn: "drop_guard", list: key, prev: prev.count, next: count }));
    return { key, kept_previous: true, count: prev.count };
  }
  const rec = {
    entries: precompute(entries),
    count,
    fetched_at: new Date().toISOString(),
    generation_date: entries.generationDate || null,
  };
  store[key] = rec;
  storeGeneration++;
  saveSnapshot(key, { count, fetched_at: rec.fetched_at, generation_date: rec.generation_date, entries: rec.entries.map(({ forms, ...rest }) => rest) });
  return { key, count, kept_previous: false };
}

export async function initSanctions({ fxFetch = fetchWithRetry, background = true } = {}) {
  // snapshots first for fast restart, then refresh in background
  await Promise.all(Object.keys(LOADERS).map(async (key) => {
    const snap = await loadSnapshot(key);
    if (snap?.entries?.length) {
      store[key] = {
        entries: precompute(snap.entries),
        count: snap.count,
        fetched_at: snap.fetched_at,
        generation_date: snap.generation_date || null,
      };
    }
  }));
  const doRefresh = async () => {
    for (const key of Object.keys(LOADERS)) {
      try {
        await refreshList(key, { fxFetch });
      } catch (e) {
        console.error(JSON.stringify({ ts: new Date().toISOString(), svc: "sanctions", warn: "refresh_failed", list: key, err: String(e?.message || e).slice(0, 120) }));
      }
    }
  };
  if (background) {
    doRefresh();
    const t = setInterval(doRefresh, REFRESH_MS);
    t.unref?.();
    return { mode: "background" };
  }
  await doRefresh();
  return { mode: "inline" };
}

export function sanctionsStatus() {
  const out = {};
  for (const [key, rec] of Object.entries(store)) {
    out[key] = rec
      ? { loaded: true, count: rec.count, fetched_at: rec.fetched_at, age_minutes: Math.round((Date.now() - Date.parse(rec.fetched_at)) / 60000) }
      : { loaded: false };
  }
  return out;
}

// injectable for tests: set store contents directly
export function _setListForTests(key, entries, fetchedAt) {
  storeGeneration++;
  store[key] = {
    entries: precompute(entries),
    count: entries.length,
    fetched_at: fetchedAt || new Date().toISOString(),
    generation_date: null,
  };
}
export function _clearListsForTests() {
  for (const k of Object.keys(store)) store[k] = null;
}

// ---- screening ---------------------------------------------------------------

const NON_SDN_STALE_MS = 48 * 3600_000;

function listAvailable(key) {
  const rec = store[key];
  if (!rec) return false;
  if (key === "ofac_sdn") return Date.now() - Date.parse(rec.fetched_at) <= SDN_MAX_AGE_MS;
  return true;
}

function listStale(key, now) {
  const rec = store[key];
  if (!rec || key === "ofac_sdn") return false;
  return now - Date.parse(rec.fetched_at) > NON_SDN_STALE_MS;
}

export function screenName(rawName, { now = Date.now() } = {}) {
  if (rawName == null || typeof rawName !== "string" || !rawName.trim()) {
    throw badInput("missing required parameter: name");
  }
  const name = rawName.trim().slice(0, 200);
  const sdn = store.ofac_sdn;
  if (!sdn) throw upstreamError("the OFAC SDN list has never loaded — screening cannot fail open");
  if (now - Date.parse(sdn.fetched_at) > SDN_MAX_AGE_MS) {
    throw upstreamError(`the OFAC SDN list is older than 48 hours (fetched ${sdn.fetched_at}) — screening is refused rather than run on stale data`);
  }

  // 30. identical-query cache, 5 minutes, invalidated on list refresh
  const cacheKey = `${storeGeneration}|${name.toLowerCase()}`;
  const cached = queryCache.get(cacheKey);
  if (cached && now - cached.at < QUERY_CACHE_MS) return structuredClone(cached.out);

  const out = screenUncached(name, now);
  queryCache.set(cacheKey, { at: now, out: structuredClone(out) });
  if (queryCache.size > 500) queryCache.delete(queryCache.keys().next().value);
  return out;
}

function screenUncached(name, now) {
  const unavailable = [];
  const staleLists = [];
  for (const key of Object.keys(LOADERS)) {
    if (!listAvailable(key)) unavailable.push(key);
    else if (listStale(key, now)) staleLists.push(key);
  }

  const addr = looksLikeAddress(name);
  const imo = imoQuery(name);
  const timeStr = new Date(now).toISOString().slice(0, 16).replace("T", " ") + " UTC";

  // ---- address queries: exact compare only, never name matching ----
  if (addr) {
    const matches = [];
    const listsChecked = [];
    let totalAddresses = 0;
    for (const key of Object.keys(LOADERS)) {
      const rec = store[key];
      if (!listAvailable(key)) continue;
      const walletsInList = new Set(rec.entries.flatMap((e) => (e.wallets || []).map((w) => w.address))).size;
      if (!walletsInList) continue; // lists for address queries hold only address-bearing lists
      totalAddresses += walletsInList;
      listsChecked.push({
        key, label: LIST_LABELS[key], entries: rec.count, addresses: walletsInList,
        fetched_at: rec.fetched_at, publication_time: rec.generation_date || null,
        ...(listStale(key, now) ? { stale: true } : {}),
      });
      for (const e of rec.entries) {
        for (const w of e.wallets || []) {
          if (addressEquals(w.address, addr.address, addr.kind)) {
            matches.push(makeMatch(e, key, 1.0, "exact_address", w.address));
          }
        }
      }
    }
    const matched = matches.length > 0;
    let answer;
    if (matched) {
      const top = matches[0];
      answer = `Yes: address ${name} is on the ${top.list} list as a digital currency address of ${top.listed_name} (entry ${top.entry_id}), checked ${timeStr}.`;
    } else {
      answer = `No: address ${name} is not among the ${totalAddresses} digital-currency addresses on the OFAC SDN list, checked ${timeStr}. The other lists are not screened by address.`;
    }
    const out = {
      answer,
      confidence: matched ? 0.97 : listsChecked.length ? 0.9 : 0.5,
      name,
      matched,
      match_score: matched ? 1 : 0,
      matches: matches.slice(0, 10),
      possible_matches: [],
      lists: listsChecked,
      lists_unavailable: unavailable.map((k) => LIST_LABELS[k]),
      reason: matched
        ? "An exact address match is a screening hit on that address; funds-flow exposure still needs case analysis."
        : "An exact-address screen against the parsed OFAC digital-currency addresses only; absence here is not proof of innocence for other addresses or names.",
      as_of: new Date().toISOString(),
    };
    out.evidence_sha256 = evidenceHash({ name, matched, totalAddresses });
    return answered(out);
  }

  // ---- name queries ----
  // 25. dual query forms: entity form drops legal suffixes, individual form keeps them
  const prepEntity = prepName(name, true);
  const prepIndividual = prepName(name, false);

  const matches = [];
  const possible = [];
  const listsChecked = [];

  for (const key of Object.keys(LOADERS)) {
    const rec = store[key];
    if (!listAvailable(key)) continue;
    listsChecked.push({
      key,
      label: LIST_LABELS[key],
      entries: rec.count,
      fetched_at: rec.fetched_at,
      publication_time: rec.generation_date || null,
      ...(listStale(key, now) ? { stale: true } : {}),
    });
    for (const e of rec.entries) {
      if (imo && e.imo?.includes(imo)) {
        matches.push(makeMatch(e, key, 1.0, "exact_imo", e.name));
        continue;
      }
      if (imo) continue;
      const isIndividual = e.type === "individual";
      const prep = isIndividual ? prepIndividual : prepEntity;
      const hits = matchNameAgainst(prep, e.forms, { entityType: e.type });
      if (!hits.length) continue;
      const best = hits.sort((a, b) => b.score - a.score)[0];
      if (best.match_type === "possible") {
        possible.push(makeMatch(e, key, best.score, "fuzzy_possible", best.nameForm.raw));
      } else {
        matches.push(makeMatch(e, key, best.score, best.match_type, best.nameForm.raw));
      }
    }
  }

  matches.sort((a, b) => b.score - a.score);
  possible.sort((a, b) => b.score - a.score);
  const dedup = (arr) => {
    const seen = new Set();
    return arr.filter((m) => {
      const k = `${m.list}|${m.entry_id}|${m.matched_alias}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
  };
  const finalMatches = dedup(matches).slice(0, 10);
  const finalPossible = dedup(possible).filter((p) => !finalMatches.some((m) => m.list === p.list && m.entry_id === p.entry_id)).slice(0, 10);

  const matched = finalMatches.length > 0;
  const matchScore = finalMatches[0]?.score ?? 0;
  const checkedLabels = listsChecked.map((l) => LIST_LABELS[l.key]);

  let answer;
  if (matched) {
    const top = finalMatches[0];
    const others = [...new Set(finalMatches.slice(1).map((m) => m.list))].filter((l) => l !== top.list);
    const programs = top.programs.length ? `programs ${top.programs.join(", ")}, ` : "";
    answer = `Yes: "${name}" matches ${top.listed_name} on the ${top.list} list (${programs}entry ${top.entry_id})${others.length ? `, and on ${others.join(", ")}` : ""}, checked ${timeStr}.`;
  } else if (finalPossible.length) {
    answer = `No: "${name}" does not match any entry on the ${checkedLabels.join(", ")} sanctions lists, checked ${timeStr}. ${finalPossible.length} near match${finalPossible.length > 1 ? "es are" : " is"} listed for manual review.`;
  } else {
    answer = `No: "${name}" does not match any entry on the ${checkedLabels.join(", ")} sanctions lists, checked ${timeStr}.`;
  }
  const degradedNotes = [];
  if (unavailable.length) degradedNotes.push(`${unavailable.map((k) => LIST_LABELS[k]).join(", ")} ${unavailable.length > 1 ? "were" : "was"} unavailable for this check`);
  if (staleLists.length) degradedNotes.push(`${staleLists.map((k) => LIST_LABELS[k]).join(", ")} ${staleLists.length > 1 ? "are" : "is"} older than 48 hours`);
  if (degradedNotes.length) answer += ` Note: ${degradedNotes.join("; ")}.`;

  let confidence;
  if (matched) confidence = finalMatches[0].match_type === "exact" || finalMatches[0].match_type.startsWith("exact_") ? 0.97 : finalMatches[0].match_type === "partial_name" ? 0.9 : 0.85;
  else confidence = (unavailable.length || staleLists.length) ? 0.6 : 0.93;

  const out = {
    answer,
    confidence,
    name,
    matched,
    match_score: matched ? matchScore : 0,
    matches: finalMatches,
    possible_matches: finalPossible,
    lists: listsChecked,
    lists_unavailable: unavailable.map((k) => LIST_LABELS[k]),
    reason: matched
      ? "A name match is a screening hit, not proof of identity — listed names are common and identifiers must be compared before treating the subject as the listed party."
      : "No match at the configured exact, partial or fuzzy thresholds; a screening clear, not proof the subject is unlisted under another spelling.",
    as_of: new Date().toISOString(),
  };
  out.evidence_sha256 = evidenceHash({
    name, matched, top: finalMatches[0]?.entry_id ?? null,
    lists: listsChecked.map((l) => [l.key, l.entries, l.fetched_at]),
  });
  return answered(out);
}

function prepName(name, entity) {
  const norm = normalizeName(name, { entity });
  const tokens = tokensOf(norm);
  return { norm, tokens, sortedStr: sortedTokenString(tokens) };
}

function makeMatch(e, listKey, score, matchType, matchedAlias) {
  return {
    listed_name: e.name,
    matched_alias: matchedAlias || e.name,
    list: LIST_LABELS[listKey],
    entry_id: e.id,
    type: e.type,
    programs: e.programs || [],
    score: Number(score.toFixed(4)),
    match_type: matchType,
  };
}

export function sanctionsHealth() {
  const st = sanctionsStatus();
  // 4. not ok until OFAC SDN is loaded and fresh — screening fails closed below that line
  const sdnReady = Boolean(store.ofac_sdn) && Date.now() - Date.parse(store.ofac_sdn.fetched_at) <= SDN_MAX_AGE_MS;
  return {
    ok: sdnReady,
    lists: Object.fromEntries(Object.entries(st).map(([k, v]) => [LIST_LABELS[k], v])),
    fail_closed: "OFAC SDN missing or older than 48h returns 503",
  };
}
