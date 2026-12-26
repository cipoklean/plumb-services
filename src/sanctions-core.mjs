// sanctions-core.mjs — list parsing and matching primitives, pure and
// dependency-free so tests can exercise them without network or storage.

// ---- text normalisation ----------------------------------------------------

const LEGAL_SUFFIXES = new Set(["inc", "llc", "ltd", "plc", "corp", "co", "company", "gmbh", "ag", "sa", "ooo", "oao", "pao", "pjsc", "jsc"]);

const TRANSLITERATE = {
  "ł": "l", "Ł": "L", "ø": "o", "Ø": "O", "đ": "d", "Đ": "D", "ß": "ss",
  "æ": "ae", "Æ": "AE", "œ": "oe", "Œ": "OE", "ı": "i", "þ": "th", "Þ": "TH", "ð": "d", "Ð": "D",
};

export function normalizeName(s, { entity = true } = {}) {
  let raw = String(s || "");
  raw = [...raw].map((ch) => TRANSLITERATE[ch] || ch).join("");
  let x = raw.normalize("NFKD").replace(/[̀-ͯ]/g, "");
  x = x.replace(/[^\p{L}\p{N}]/gu, " ");
  x = x.toLowerCase().replace(/\s+/g, " ").trim();
  if (entity) {
    const toks = x.split(" ").filter((t) => !LEGAL_SUFFIXES.has(t));
    if (toks.length) x = toks.join(" ");
  }
  return x;
}

export function tokensOf(norm) {
  return norm ? norm.split(" ").filter(Boolean) : [];
}

export function sortedTokenString(tokens) {
  return [...tokens].sort().join(" ");
}

// ---- Jaro-Winkler ----------------------------------------------------------

export function jaroWinkler(a, b) {
  if (a === b) return 1;
  if (!a.length || !b.length) return 0;
  const matchDist = Math.floor(Math.max(a.length, b.length) / 2) - 1;
  const aM = new Array(a.length).fill(false);
  const bM = new Array(b.length).fill(false);
  let matches = 0;
  for (let i = 0; i < a.length; i++) {
    const start = Math.max(0, i - matchDist);
    const end = Math.min(i + matchDist + 1, b.length);
    for (let j = start; j < end; j++) {
      if (bM[j] || a[i] !== b[j]) continue;
      aM[i] = bM[j] = true;
      matches++;
      break;
    }
  }
  if (!matches) return 0;
  let t = 0, k = 0;
  for (let i = 0; i < a.length; i++) {
    if (!aM[i]) continue;
    while (!bM[k]) k++;
    if (a[i] !== b[k]) t++;
    k++;
  }
  t /= 2;
  const jaro = (matches / a.length + matches / b.length + (matches - t) / matches) / 3;
  let prefix = 0;
  for (let i = 0; i < Math.min(4, a.length, b.length); i++) {
    if (a[i] === b[i]) prefix++;
    else break;
  }
  return jaro + prefix * 0.1 * (1 - jaro);
}

// ---- streaming CSV parser ---------------------------------------------------
// Incremental parser handling quoted fields with embedded quotes/newlines.
// Feed chunks via push(); rows are emitted to onRow(array-of-fields).

export function csvStreamParser(delim, onRow) {
  let buf = "";
  let field = "";
  let row = [];
  let inQuotes = false;
  let fieldStarted = false;

  function endField() {
    row.push(field);
    field = "";
    fieldStarted = false;
  }
  function endRow() {
    endField();
    onRow(row);
    row = [];
  }

  return {
    push(chunk) {
      buf += chunk;
      let out = "";
      for (let i = 0; i < buf.length; i++) {
        const c = buf[i];
        if (inQuotes) {
          if (c === '"') {
            if (buf[i + 1] === '"') { field += '"'; i++; }
            else inQuotes = false;
          } else {
            field += c;
          }
          continue;
        }
        if (c === '"' && !fieldStarted) { inQuotes = true; fieldStarted = true; continue; }
        if (c === delim) { endField(); continue; }
        if (c === "\n") {
          // only end a row at a real newline outside quotes
          endRow();
          continue;
        }
        if (c === "\r") continue;
        field += c;
        fieldStarted = true;
      }
      buf = "";
      return out;
    },
    flush() {
      if (field.length || row.length) endRow();
    },
  };
}

// ---- OFAC parsing -----------------------------------------------------------

// SDN/CONS primary rows: ent_num, name, type, program, title, callsign,
// vess_type, tonnage, grt, vess_flag, vess_owner, remarks
export function parseOfacPrimaryRow(fields) {
  if (fields.length < 4) return null;
  const num = fields[0]?.trim();
  if (!num || !/^\d+$/.test(num)) return null;
  const clean = (s) => {
    const v = (s || "").trim();
    return v === "-0-" ? "" : v;
  };
  return {
    id: num,
    name: clean(fields[1]),
    type: clean(fields[2]) || "unknown",
    programs: clean(fields[3]).split(/[;,]|\]\s*\[/).map((x) => x.trim().replace(/^[\[]|[\]]$/g, "")).filter(Boolean),
    remarks: (fields[11] || "").trim() === "-0-" ? "" : (fields[11] || ""),
  };
}

// ALT rows: ent_num, alt_num, alt_type, alt_name, alt_remarks
export function parseOfacAltRow(fields) {
  if (fields.length < 4) return null;
  const entNum = fields[0]?.trim();
  if (!entNum || !/^\d+$/.test(entNum)) return null;
  const clean = (s) => {
    const v = (s || "").trim();
    return v === "-0-" ? "" : v;
  };
  return { entryId: entNum, type: clean(fields[2]), name: clean(fields[3]) };
}

export function extractWallets(remarks) {
  const out = [];
  if (!remarks) return out;
  const re = /Digital\s*Currency\s*Address\s*-\s*([A-Za-z0-9]+)\s+([A-Za-z0-9]+)/g;
  let m;
  while ((m = re.exec(remarks))) {
    out.push({ symbol: m[1].toUpperCase(), address: m[2] });
  }
  return out;
}

export function extractImo(text) {
  const out = [];
  if (!text) return out;
  const re = /IMO\s*(?:Number\s*)?(?:No\.?\s*)?#?\s*(\d{7})\b/gi;
  let m;
  while ((m = re.exec(text))) out.push(m[1]);
  return out;
}

// ---- UN XML parsing ---------------------------------------------------------

function decodeXmlEntities(s) {
  return String(s || "")
    .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, n) => String.fromCodePoint(parseInt(n, 16)))
    .replace(/&amp;/g, "&");
}

export function parseUnXml(xml) {
  const entries = [];
  const grab = (block, tag) => {
    const m = block.match(new RegExp(`<${tag}>([^<]*)</${tag}>`));
    return m ? decodeXmlEntities(m[1].trim()) : "";
  };
  const grabAll = (block, re) => [...block.matchAll(re)];
  for (const m of xml.matchAll(/<INDIVIDUAL>([\s\S]*?)<\/INDIVIDUAL>/g)) {
    const b = m[1];
    const first = grab(b, "FIRST_NAME"), second = grab(b, "SECOND_NAME"), third = grab(b, "THIRD_NAME"), fourth = grab(b, "FOURTH_NAME");
    const name = [first, second, third, fourth].filter(Boolean).join(" ");
    if (!name) continue;
    const aliases = [];
    for (const am of b.matchAll(/<ALIAS_NAME>([^<]+)<\/ALIAS_NAME>/g)) aliases.push(decodeXmlEntities(am[1].trim()));
    entries.push({
      id: grab(b, "REFERENCE_NUMBER") || `un-${entries.length}`,
      name,
      type: "individual",
      programs: [grab(b, "UN_LIST_TYPE")].filter(Boolean),
      aliases,
      remarks: (grab(b, "COMMENTS1") || "").slice(0, 400),
    });
  }
  for (const m of xml.matchAll(/<ENTITY>([\s\S]*?)<\/ENTITY>/g)) {
    const b = m[1];
    const name = grab(b, "NAME") || grab(b, "FIRST_NAME");
    if (!name) continue;
    const aliases = [];
    for (const am of b.matchAll(/<ALIAS_NAME>([^<]+)<\/ALIAS_NAME>/g)) aliases.push(decodeXmlEntities(am[1].trim()));
    entries.push({
      id: grab(b, "REFERENCE_NUMBER") || `un-e-${entries.length}`,
      name,
      type: "entity",
      programs: [grab(b, "UN_LIST_TYPE")].filter(Boolean),
      aliases,
      remarks: (grab(b, "COMMENTS1") || "").slice(0, 400),
    });
  }
  return entries;
}

// ---- matching ---------------------------------------------------------------

export function sameTokenSet(a, b) {
  if (a.length !== b.length) return false;
  return sortedTokenString(a) === sortedTokenString(b);
}

// entry.names: precomputed [{raw, norm, tokens, sortedStr}]
// query prepped: {norm, tokens, sortedStr}
// 28. possible-match floor
export const POSSIBLE_FLOOR = 0.90;

// letter-histogram upper bound on Jaro-Winkler: characters that cannot pair
// cap the achievable score. The bound is exact-only-upward, so no true
// candidate is ever skipped.
// histograms depend only on the token array, which is stable per name form
// across every scan — cache them on the array identity so a scan pays for the
// histogram once per form per process, not once per query. Slots: a-z, 0-9,
// space; non-ascii chars (cyrillic etc.) are counted in a side map so the
// bound stays exact for them.
const histCache = new WeakMap();
function letterHist(xs) {
  let h = histCache.get(xs);
  if (h) return h;
  const arr = new Int16Array(37);
  let extra = null;
  let total = 0;
  for (const x of xs) {
    for (let i = 0; i < x.length; i++) {
      total++;
      const c = x.charCodeAt(i);
      if (c >= 97 && c <= 122) arr[c - 97]++;
      else if (c >= 48 && c <= 57) arr[c - 48 + 26]++;
      else if (c === 32) arr[36]++;
      else (extra ||= new Map()).set(c, (extra.get(c) || 0) + 1);
    }
  }
  // the compared strings join tokens with single spaces — those spaces pair
  // too, so they belong in the histograms
  for (let i = 0; i < xs.length - 1; i++) { total++; arr[36]++; }
  h = { arr, extra, total };
  histCache.set(xs, h);
  return h;
}

export function primeHistogram(tokenArrays) {
  for (const xs of tokenArrays) letterHist(xs);
}

export function jwUpperBound(aTokens, bTokens) {
  if (!aTokens.length || !bTokens.length) return 0;
  const ha = letterHist(aTokens), hb = letterHist(bTokens);
  const A = ha.arr, B = hb.arr;
  let shared = 0;
  for (let i = 0; i < 37; i++) shared += A[i] < B[i] ? A[i] : B[i];
  if (ha.extra || hb.extra) {
    const small = (ha.extra?.size || 0) <= (hb.extra?.size || 0) ? ha.extra : hb.extra;
    const large = small === ha.extra ? hb.extra : ha.extra;
    if (small) for (const [c, n] of small) shared += Math.min(n, large?.get(c) || 0);
  }
  if (!shared) return 0;
  const jaroMax = (shared / ha.total + shared / hb.total + 1) / 3;
  return Math.min(1, jaroMax + 0.4 * (1 - jaroMax));
}

const GENERIC_ENTITY_TOKENS = new Set(("bank trading company group international national general global first industrial commercial trade investment holding holdings services shipping oil petroleum energy technology center centre organization foundation limited").split(" "));

export function matchNameAgainst(prep, nameForms, { entityType = "entity" } = {}) {
  const results = [];
  const qLen = prep.sortedStr.length;
  for (const nf of nameForms) {
    if (!nf.norm) continue;
    // (a) exact: equal normalised strings or equal token multisets — both are
    // exactly the cases where the sorted token strings are equal
    if (prep.sortedStr === nf.sortedStr || prep.norm === nf.norm) {
      results.push({ score: 1.0, match_type: "exact", nameForm: nf });
      continue;
    }
    if (prep.tokens.length >= 2) {
      // (b) partial: individuals keep plain containment; entities, vessels and
      // aircraft need a contiguous run at the START of the listed name plus at
      // least one non-generic query token. Containment is impossible when the
      // listed name has fewer tokens.
      const nfSet = nf.tokenSet || (nf.tokenSet = new Set(nf.tokens));
      // A two-word query is not a match just because both names appear in a
      // four-word listing: "Maria Garcia" must not hit
      // "GARCIA DURAN, Maria Del Rosario", and "North Korea" must not hit
      // "NORTH KOREA'S FOREIGN TRADE BANK". Partial matches allow at most one
      // extra listing token (a middle name or second surname).
      const tokenCountOk = nf.tokens.length <= prep.tokens.length + 1;
      if (tokenCountOk && nf.tokens.length >= (prep.uniqueCount || (prep.uniqueCount = new Set(prep.tokens).size)) && prep.tokens.every((t) => nfSet.has(t))) {
        let qualifies = true;
        if (entityType !== "individual") {
          const contiguousStart = nf.tokens.length >= prep.tokens.length
            && prep.tokens.every((t, i) => nf.tokens[i] === t);
          const hasNonGeneric = prep.tokens.some((t) => !GENERIC_ENTITY_TOKENS.has(t));
          qualifies = contiguousStart && hasNonGeneric;
        }
        if (qualifies) {
          results.push({ score: 0.95, match_type: "partial_name", nameForm: nf });
          continue;
        }
      }
      // (c) fuzzy with exact upper bounds as skips. Length ratio first: for
      // jaro-winkler to reach the floor the lengths cannot differ beyond a
      // factor of 2 (j <= (2 + min/max) / 3 and jw <= j + 0.4(1 - j)).
      const nLen = nf.len ?? nf.sortedStr.length;
      const ratio = nLen < qLen ? nLen / qLen : qLen / nLen;
      if (ratio < 0.5) continue;
      const upper = jwUpperBound(prep.tokens, nf.tokens);
      if (upper >= POSSIBLE_FLOOR) {
        const jw = jaroWinkler(prep.sortedStr, nf.sortedStr);
        if (jw >= POSSIBLE_FLOOR) {
          let strict = false;
          if (jw >= 0.94 && prep.tokens.length === nf.tokens.length) {
            const ps = [...prep.tokens].sort();
            const ns = [...nf.tokens].sort();
            let minPair = 1;
            for (let i = 0; i < ps.length; i++) {
              minPair = Math.min(minPair, jaroWinkler(ps[i], ns[i]));
            }
            strict = minPair >= 0.85;
          }
          results.push(strict
            ? { score: jw, match_type: "fuzzy", nameForm: nf }
            : { score: jw, match_type: "possible", nameForm: nf });
        }
      }
    }
  }
  return results;
}

export function looksLikeAddress(q) {
  const s = q.trim();
  if (/^0x[0-9a-fA-F]{40}$/.test(s)) return { kind: "evm", address: s };
  if (/^0x[0-9a-fA-F]{10,}$/.test(s)) return { kind: "generic", address: s }; // 0x non-EVM lengths
  if (/^(bc1|ltc1)[02-9ac-hj-np-z]{10,80}$/i.test(s)) return { kind: "bech32", address: s };
  // any single token of >=25 alphanumerics containing a digit is an address
  // query: 0x non-EVM lengths, XMR-length strings, base58 families — and it
  // never falls through to name matching
  if (/^[A-Za-z0-9]+$/.test(s) && s.length >= 25 && /\d/.test(s)) return { kind: "generic", address: s };
  return null;
}

export function addressEquals(stored, query, kind) {
  if (/^0x/i.test(stored) || /^0x/i.test(query)) {
    return stored.toLowerCase() === query.toLowerCase();
  }
  if (kind === "bech32" || /^(bc1|ltc1)/i.test(stored)) {
    return stored.toLowerCase() === query.toLowerCase();
  }
  return stored === query;
}

export function imoQuery(q) {
  const m = q.trim().match(/^(?:imo\s*(?:number|no\.?)?\s*#?\s*)?(\d{7})$/i);
  return m ? m[1] : null;
}
