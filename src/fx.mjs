// fx.mjs — USD-quoted fiat exchange rates from independent public sources.
// rate = median of available sources; quorum drives confidence.

import { fetchWithRetry, deduped, ttlCache, answered, decline, upstreamError, badInput, evidenceHash } from "./common.mjs";

const FIAT = new Set(("AED AFN ALL AMD AOA ARS AUD AWG AZN BAM BBD BDT BHD BIF BMD BND BOB BRL BSD BTN BWP BYN BZD CAD CDF CHF CLP CNY COP CRC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP GMD GNF GTQ GYD HKD HNL HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KRW KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MYR MZN NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RON RSD RUB RWF SAR SBD SCR SDG SEK SGD SHP SLE SOS SRD SSP STN SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD UYU UZS VES VND VUV WST XAF XCD XCG XOF XPF YER ZAR ZMW ZWG").split(" "));

const NAMES = {
  euro: "EUR", euros: "EUR",
  "canadian dollar": "CAD", "canadian dollars": "CAD", loonie: "CAD",
  "swedish krona": "SEK", krona: "SEK", kronor: "SEK", "swedish kronor": "SEK",
  pound: "GBP", pounds: "GBP", sterling: "GBP", "british pound": "GBP",
  yen: "JPY", "japanese yen": "JPY",
  dollar: "USD", "us dollar": "USD", "swiss franc": "CHF", franc: "CHF",
  "australian dollar": "AUD", "new zealand dollar": "NZD", "norwegian krone": "NOK",
  "danish krone": "DKK", "polish zloty": "PLN", yuan: "CNY", "chinese yuan": "CNY",
  "hong kong dollar": "HKD", "singapore dollar": "SGD", "indian rupee": "INR",
  "mexican peso": "MXN", "brazilian real": "BRL", "south korean won": "KRW", won: "KRW",
  "turkish lira": "TRY", lira: "TRY", "south african rand": "ZAR", rand: "ZAR",
  "russian ruble": "RUB", ruble: "RUB", "czech koruna": "CZK",
};

// Resolve any-case codes, names and pair forms to the non-USD side of a
// USD pair. Returns {currency} or {error}.
export function resolveCurrency(input) {
  if (input == null || typeof input !== "string" || !input.trim()) {
    return { error: "missing required parameter: currency" };
  }
  let s = input.trim();
  // names first: "dollar", "pounds", "kronor" are six letters and must never
  // be read as pairs
  const lowerFirst = s.toLowerCase().replace(/\s+/g, " ").trim();
  if (NAMES[lowerFirst]) return { currency: NAMES[lowerFirst] };
  // pair forms: USD/EUR, EUR/USD, EURUSD, usd-eur — a separatorless six-letter
  // string is a pair only when one half is a real ISO code
  const hasSep = /[\/\-]/.test(s);
  const compact = s.replace(/[\s\/\-]/g, "");
  const pair = /^[A-Za-z]{6}$/.test(compact) && (hasSep || FIAT.has(compact.slice(0, 3).toUpperCase()) || FIAT.has(compact.slice(3).toUpperCase()))
    ? compact.toUpperCase()
    : null;
  if (pair) {
    const a = pair.slice(0, 3), b = pair.slice(3);
    if (a === "USD" && FIAT.has(b)) return { currency: b, pairForm: `USD/${b}` };
    if (b === "USD" && FIAT.has(a)) return { currency: a, pairForm: `USD/${a}`, inverseForm: true };
    if (a === "USD" || b === "USD") return { error: `unknown currency in pair "${input}"` };
    if (hasSep) return { error: `pair "${input}" has no USD side — this service quotes per USD` };
    return { error: `"${input}" is not an ISO-4217 fiat currency code — crypto assets and unknown codes are not served`, unknown: true };
  }
  const lower = lowerFirst;
  if (NAMES[lower]) return { currency: NAMES[lower] };
  const code = s.toUpperCase();
  if (/^[A-Z]{3}$/.test(code)) {
    if (FIAT.has(code)) return { currency: code };
    // crypto or unknown: both decline, message distinguishes
    return { error: `"${input}" is not an ISO-4217 fiat currency code — crypto assets and unknown codes are not served`, unknown: true };
  }
  return { error: `cannot resolve "${input}" to an ISO-4217 fiat currency` };
}

// ---- sources ---------------------------------------------------------------
// Every source exposes { name, url, fetched_at, rates: Map(code -> units per 1 USD) }.
// fxFetch is injectable for tests: async (url) => Response-like.

async function srcCoinbase(fxFetch) {
  const url = "https://api.coinbase.com/v2/exchange-rates?currency=USD";
  const res = await fxFetch(url);
  if (!res.ok) throw new Error(`coinbase HTTP ${res.status}`);
  const j = await res.json();
  const out = new Map();
  for (const [k, v] of Object.entries(j?.data?.rates || {})) {
    const n = Number(v);
    if (FIAT.has(k) && Number.isFinite(n) && n > 0) out.set(k, n);
  }
  if (!out.size) throw new Error("coinbase payload had no fiat rates");
  return { rates: out, kind: "live" };
}

// Kraken lists only some pairs. X-per-USD either as USD-quoted pairs
// (XXBTZUSD style, fiat names differ) — we map the ones it lists:
// EURUSD/GBPUSD/AUDUSD/etc are priced USD-per-X (invert); USDCAD/USDJPY/etc
// are X-per-USD (use as-is).
const KRAKEN_PAIRS = {
  // verified against /0/public/AssetPairs: the only fiat/USD pairs listed.
  // pairName: [currency, inverted] — inverted pairs are priced USD-per-X.
  EURUSD: ["EUR", true], GBPUSD: ["GBP", true], AUDUSD: ["AUD", true],
  USDCAD: ["CAD", false], USDJPY: ["JPY", false], USDCHF: ["CHF", false],
};
async function srcKraken(fxFetch) {
  const names = Object.keys(KRAKEN_PAIRS);
  const url = `https://api.kraken.com/0/public/Ticker?pair=${names.join(",")}`;
  const res = await fxFetch(url);
  if (!res.ok) throw new Error(`kraken HTTP ${res.status}`);
  const j = await res.json();
  if (j?.error?.length) throw new Error(`kraken error: ${j.error[0]}`);
  const out = new Map();
  for (const [k, v] of Object.entries(j?.result || {})) {
    // Kraken answers with internal names: fiat legs gain a Z prefix
    // (ZEURZUSD for EURUSD, ZUSDZCAD for USDCAD). Normalise them back.
    const m = k.match(/^[XZ]?([A-Z]{3})[XZ]?([A-Z]{3})$/);
    const spec = KRAKEN_PAIRS[k] || (m ? KRAKEN_PAIRS[`${m[1]}${m[2]}`] : undefined);
    if (!spec) continue;
    const price = Number(v?.c?.[0]);
    if (!Number.isFinite(price) || price <= 0) continue;
    const [cur, inverted] = spec;
    out.set(cur, inverted ? 1 / price : price);
  }
  if (!out.size) throw new Error("kraken payload had no usable fiat pairs");
  return { rates: out, kind: "live" };
}

// ECB eurofxref daily: EUR base — units of currency per 1 EUR. Cross through
// EUR: units of X per USD = (X per EUR) / (USD per EUR).
async function srcEcb(fxFetch) {
  const url = "https://www.ecb.europa.eu/stats/eurofxref/eurofxref-daily.xml";
  const res = await fxFetch(url);
  if (!res.ok) throw new Error(`ecb HTTP ${res.status}`);
  const xml = await res.text();
  const perEur = new Map();
  for (const m of xml.matchAll(/currency='([A-Z]{3})'\s+rate='([0-9.]+)'/g)) {
    perEur.set(m[1], Number(m[2]));
  }
  if (!perEur.size || !perEur.get("USD")) throw new Error("ecb payload missing USD");
  const timeM = xml.match(/time='([0-9-]+)'/);
  const usdPerEur = perEur.get("USD");
  const out = new Map();
  for (const [k, v] of perEur) {
    if (k !== "USD" && FIAT.has(k)) out.set(k, v / usdPerEur);
  }
  out.set("EUR", 1 / usdPerEur); // the base itself: EUR per 1 USD
  return { rates: out, kind: "daily", observed_at: timeM ? `${timeM[1]}T16:00:00Z` : null };
}

async function srcErApi(fxFetch) {
  const url = "https://open.er-api.com/v6/latest/USD";
  const res = await fxFetch(url);
  if (!res.ok) throw new Error(`er-api HTTP ${res.status}`);
  const j = await res.json();
  const out = new Map();
  for (const [k, v] of Object.entries(j?.rates || {})) {
    if (FIAT.has(k) && Number.isFinite(v) && v > 0 && k !== "USD") out.set(k, v);
  }
  if (!out.size) throw new Error("er-api payload had no fiat rates");
  const obs = j?.time_last_update_utc ? new Date(j.time_last_update_utc).toISOString() : null;
  return { rates: out, kind: "daily", observed_at: obs };
}

const SOURCES = [
  { name: "coinbase", attribution: "Coinbase exchange-rates API", fn: srcCoinbase },
  { name: "kraken", attribution: "Kraken public ticker API", fn: srcKraken },
  { name: "ecb", attribution: "European Central Bank euro foreign exchange reference rates", fn: srcEcb },
  { name: "open_er_api", attribution: "Rates By Exchange Rate API (https://www.exchangerate-api.com)", fn: srcErApi },
];

const LIVE_CACHE_MS = 30_000;
const DAILY_CACHE_MS = 3_600_000;

async function loadSource(src, fxFetch) {
  return deduped(`fx:${src.name}`, async () => {
    const cacheKey = `fxsrc:${src.name}`;
    const hit = sourceCache.get(cacheKey);
    if (hit) return hit;
    const data = await src.fn(fxFetch);
    const value = { ...data, name: src.name, attribution: src.attribution, fetched_at: new Date().toISOString(), observed_at: data.observed_at || new Date().toISOString() };
    sourceCache.set(cacheKey, value, data.kind === "live" ? LIVE_CACHE_MS : DAILY_CACHE_MS);
    return value;
  });
}

const sourceCache = ttlCache();

// fetchRatesFor(currency) -> {sources: [{name, attribution, value, fetched_at, kind}], errors: [{name}]}
export async function fetchRatesFor(currency, { fxFetch = fetchWithRetry } = {}) {
  const results = await Promise.allSettled(SOURCES.map((s) => loadSource(s, fxFetch)));
  const sources = [];
  const errors = [];
  results.forEach((r, i) => {
    if (r.status === "fulfilled") {
      const v = r.value.rates.get(currency);
      if (v != null) {
        sources.push({ name: r.value.name, attribution: r.value.attribution, value: v, fetched_at: r.value.fetched_at, observed_at: r.value.observed_at, kind: r.value.kind });
      } else {
        errors.push({ name: SOURCES[i].name, reason: `no rate for ${currency}` });
      }
    } else {
      errors.push({ name: SOURCES[i].name, reason: "unreachable" });
    }
  });
  return { sources, errors };
}

function median(xs) {
  const s = [...xs].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

function quorumOf(values, med) {
  const within = (pct) => values.filter((v) => Math.abs(v - med) / med <= pct / 100).length;
  if (values.length >= 2 && within(0.5) >= 2) return { confidence: 0.97, quorum_agreed: true };
  if (values.length >= 2 && within(1) >= 2) return { confidence: 0.85, quorum_agreed: true };
  return { confidence: 0.6, quorum_agreed: false };
}

function spreadPct(values, med) {
  return ((Math.max(...values) - Math.min(...values)) / med) * 100;
}

export function consensusAnswer({ currency, sources, errors, context }) {
  if (!sources.length) {
    throw upstreamError(`all FX rate sources are unavailable — no rate for ${currency} can be given`);
  }
  const values = sources.map((s) => s.value);
  const med = median(values);
  const q = quorumOf(values, med);
  const spread = spreadPct(values, med);
  const srcNames = sources.map((s) => s.name).join(", ");
  // date honesty: today only when a live source contributed; otherwise the
  // newest source-observed date
  const hasLive = sources.some((s) => s.kind === "live");
  const newestObserved = sources.map((s) => s.observed_at || s.fetched_at).sort().reverse()[0];
  const when = hasLive ? new Date().toISOString().slice(0, 10) : (newestObserved || "").slice(0, 10);
  const round = (x) => Number(x.toPrecision(8));
  const agreeHalf = values.filter((v) => Math.abs(v - med) / med <= 0.005).length;
  const agreeOne = values.filter((v) => Math.abs(v - med) / med <= 0.01).length;
  const agreePhrase = q.confidence === 0.97
    ? `${agreeHalf} of ${sources.length} sources agree within 0.5%`
    : `${agreeOne} of ${sources.length} sources agree within 1%`;
  const rateSentence = q.quorum_agreed
    ? `As of ${when}, 1 US dollar buys about ${round(med)} ${currency} (median of ${sources.length} sources: ${srcNames}; ${agreePhrase}).`
    : `As of ${when}, 1 US dollar buys about ${round(med)} ${currency} (median of ${sources.length} source${sources.length > 1 ? "s" : ""}: ${srcNames}), but the sources spread ${spread.toFixed(2)}%, so confidence is reduced.`;
  const base = {
    answer: rateSentence,
    confidence: q.confidence,
    quorum_agreed: q.quorum_agreed,
    rate: round(med),
    inverse_rate: round(1 / med),
    pair: `USD/${currency}`,
    currency,
    rate_date: when,
    sources: sources.map((s) => ({ name: s.name, value: round(s.value), fetched_at: s.fetched_at, attribution: s.attribution })),
    sources_unavailable: errors.map((e) => e.name),
    attribution: ["European Central Bank", "Rates By Exchange Rate API — https://www.exchangerate-api.com"],
    as_of: new Date().toISOString(),
    ...context,
  };
  base.reason = q.quorum_agreed
    ? `Median of ${sources.length} independent rate sources that agree within 1%.`
    : sources.length === 1
      ? `Only one rate source (${sources[0].name}) was available; no quorum possible.`
      : `Sources spread ${spread.toFixed(2)}% apart; no 1% quorum.`;
  base.evidence_sha256 = evidenceHash({ currency, rate: base.rate, sources: base.sources.map((s) => [s.name, s.value]) });
  return base;
}

export async function rateHandler(params, { fxFetch } = {}) {
  const r = resolveCurrency(params.currency);
  if (r.error) {
    if (r.unknown !== false && !params.currency) throw badInput(r.error);
    return decline({
      answer: r.error,
      reason: r.error,
      rate: null,
      inverse_rate: null,
      pair: null,
      confidence: 0,
    });
  }
  if (r.currency === "USD") {
    return decline({
      answer: `The USD/USD rate is 1 by definition, so there is no exchange rate to report.`,
      reason: "currency resolved to USD itself",
      rate: null,
      inverse_rate: null,
      pair: null,
      confidence: 0,
    });
  }
  const { sources, errors } = await fetchRatesFor(r.currency, { fxFetch });
  return answered(consensusAnswer({ currency: r.currency, sources, errors, context: {} }));
}

export async function convertHandler(params, { fxFetch } = {}) {
  const from = resolveCurrency(params.from_currency);
  const to = resolveCurrency(params.to_currency);
  for (const [k, r] of [["from_currency", from], ["to_currency", to]]) {
    if (r.error) {
      if (params[k] == null || params[k] === "") throw badInput(`missing required parameter: ${k}`);
      return decline({
        answer: r.error,
        reason: `${k}: ${r.error}`,
        converted_amount: null,
        rate: null,
        confidence: 0,
      });
    }
  }
  let amount = 1;
  if (params.amount != null && params.amount !== "") {
    amount = Number(params.amount);
    if (!Number.isFinite(amount) || amount < 0 || amount > 1e15) {
      throw badInput("amount must be a finite number between 0 and 1e15");
    }
  }
  // Rates are per-USD. converted = amount / rate(from) * rate(to).
  const [fromRates, toRates] = await Promise.all(
    [...new Set([from.currency, to.currency])].map((c) => (c === "USD" ? { currency: c, sources: [{ name: "definition", value: 1, fetched_at: new Date().toISOString(), attribution: "USD/USD is 1 by definition", kind: "fixed" }], errors: [] } : fetchRatesFor(c, { fxFetch }).then((x) => ({ currency: c, ...x }))))
  );
  const byCur = new Map([...new Set([from.currency, to.currency])].map((c, i) => [c, [fromRates, toRates][i]]));
  const fa = byCur.get(from.currency);
  const ta = byCur.get(to.currency);
  if (!fa.sources.length || !ta.sources.length) {
    throw upstreamError(`all FX rate sources are unavailable — cannot convert ${from.currency} to ${to.currency}`);
  }
  const fmed = median(fa.sources.map((s) => s.value));
  const tmed = median(ta.sources.map((s) => s.value));
  const crossRate = tmed / fmed; // units of TO per 1 unit of FROM
  const converted = amount * crossRate;
  const round = (x) => Number(x.toPrecision(8));
  const when = new Date().toISOString().slice(0, 10);
  // a USD leg is definitional (rate 1, no measurement) — it neither lowers
  // confidence nor counts as a source in the answer
  const legConsensus = (leg) =>
    leg.currency === "USD"
      ? { confidence: 1, quorum_agreed: true }
      : consensusAnswer({ currency: leg.currency, sources: leg.sources, errors: leg.errors, context: {} });
  const fCons = legConsensus(fa);
  const tCons = legConsensus(ta);
  const conf = Math.min(fCons.confidence, tCons.confidence);
  const quorum = fCons.quorum_agreed && tCons.quorum_agreed;
  const answer = `As of ${when}, ${amount} ${from.currency} converts to about ${round(converted)} ${to.currency} at a cross rate of ${round(crossRate)} ${to.currency} per ${from.currency}, from independent public sources (${[...new Set([...fa.sources, ...ta.sources].map((s) => s.name).filter((n) => n !== "definition"))].join(", ")}).`;
  const out = {
    answer,
    confidence: conf,
    quorum_agreed: quorum,
    converted_amount: round(converted),
    rate: round(crossRate),
    rate_unit: `${to.currency} per ${from.currency}`,
    amount,
    from_currency: from.currency,
    to_currency: to.currency,
    rate_date: when,
    sources: [...(from.currency === "USD" ? [] : fa.sources), ...(to.currency === "USD" ? [] : ta.sources)].map((s) => ({ name: s.name, value: round(s.value), fetched_at: s.fetched_at, attribution: s.attribution })),
    attribution: ["European Central Bank", "Rates By Exchange Rate API — https://www.exchangerate-api.com"],
    as_of: new Date().toISOString(),
  };
  out.reason = quorum
    ? "Both legs resolved from independent sources in quorum."
    : "One or both legs lack a 1% source quorum; confidence reduced.";
  out.evidence_sha256 = evidenceHash({ from: from.currency, to: to.currency, amount, converted: out.converted_amount });
  return answered(out);
}

export function fxHealth() {
  return { upstreams: SOURCES.map((s) => s.name) };
}

// exposed for tests
export function _resetFxCachesForTests() {
  const m = sourceCache;
  // ttlCache has no clear(); rebuild by replacing entries
  for (const k of ["fxsrc:coinbase", "fxsrc:kraken", "fxsrc:ecb", "fxsrc:open_er_api"]) {
    m.set(k, null, 1); // expires instantly
  }
}

export const _internals = { resolveCurrency, median, SOURCES, KRAKEN_PAIRS };
