// asx.mjs — ASX equity last price from Yahoo Finance's public chart API.
// Only an AUD quote whose exchange is ASX is served; every other symbol is
// an explained decline, and a transport failure is an error, never a price.

import { answered, decline, badInput, fetchWithRetry, ttlCache, evidenceHash, upstreamError } from "./common.mjs";

const CACHE = ttlCache();
const CACHE_TTL_MS = 60_000;
let cacheEpoch = 0;

const SYMBOL_RE = /^[A-Z0-9]{1,8}$/;

export function normalizeTicker(raw) {
  if (typeof raw !== "string" || !raw.trim()) {
    throw badInput("ticker is required: an ASX code such as BHP, BHP.AX or ASX:BHP");
  }
  let s = raw.trim().toUpperCase();
  if (/\s/.test(s)) throw badInput(`ticker must not contain spaces: ${raw.trim().slice(0, 32)}`);
  if (s.startsWith("ASX:")) s = s.slice(4);
  else if (s.startsWith("ASX.")) s = s.slice(4);
  if (s.endsWith(".AX")) s = s.slice(0, -3);
  if (!SYMBOL_RE.test(s)) {
    throw badInput(`ticker must be an ASX code of 1 to 8 letters or digits (BHP, BHP.AX, ASX:BHP); got ${raw.trim().slice(0, 32)}`);
  }
  return { ticker: s, symbol: `${s}.AX` };
}

function yahooUrl(host, symbol) {
  return `https://${host}/v8/finance/chart/${encodeURIComponent(symbol)}?interval=1d&range=1d`;
}

async function readYahoo(symbol, fetcher) {
  let lastErr;
  for (const host of ["query1.finance.yahoo.com", "query2.finance.yahoo.com"]) {
    let res;
    try {
      res = await fetcher(yahooUrl(host, symbol), { headers: { accept: "application/json" } });
    } catch (e) {
      lastErr = e;
      continue;
    }
    if (!res || (res.status >= 500)) {
      lastErr = new Error(`Yahoo Finance returned HTTP ${res?.status ?? "no response"}`);
      continue;
    }
    let body;
    try {
      body = await res.json();
    } catch {
      lastErr = new Error("Yahoo Finance returned a non-JSON response");
      continue;
    }
    if (body?.chart?.error) {
      return { notFound: true, detail: String(body.chart.error.description || body.chart.error.code || "no data") };
    }
    const result = body?.chart?.result?.[0];
    const meta = result?.meta;
    if (!meta) return { notFound: true, detail: "Yahoo Finance returned no chart result" };
    const price = Number(meta.regularMarketPrice);
    const currency = String(meta.currency || "").toUpperCase();
    const exchange = String(meta.exchangeName || meta.fullExchangeName || "").toUpperCase();
    if (!Number.isFinite(price) || price <= 0) {
      return { notFound: true, detail: "Yahoo Finance returned no regular market price" };
    }
    if (currency !== "AUD" || !exchange.includes("ASX")) {
      return {
        notFound: true,
        detail: `Yahoo Finance resolved ${symbol} to ${currency || "an unknown currency"} on ${exchange || "an unknown exchange"}, not an ASX AUD quote`,
      };
    }
    const marketTime = Number(meta.regularMarketTime);
    return {
      price,
      currency,
      exchange: meta.exchangeName || meta.fullExchangeName || "ASX",
      symbol: meta.symbol || symbol,
      quoted_at: Number.isFinite(marketTime) ? new Date(marketTime * 1000).toISOString() : null,
      source: "Yahoo Finance chart API",
    };
  }
  throw upstreamError(`Yahoo Finance is unavailable for ${symbol}${lastErr ? `: ${String(lastErr.message || lastErr).slice(0, 120)}` : ""}`);
}

export async function fetchAsxQuote(symbol, { fetcher = fetchWithRetry } = {}) {
  const key = `${cacheEpoch}:${symbol}`;
  const hit = CACHE.get(key);
  if (hit) return hit;
  const quote = await readYahoo(symbol, fetcher);
  if (!quote.notFound) CACHE.set(key, quote, CACHE_TTL_MS);
  return quote;
}

export async function priceHandler(params, { fetcher = fetchWithRetry } = {}) {
  const { ticker, symbol } = normalizeTicker(params.ticker);
  const quote = await fetchAsxQuote(symbol, { fetcher });
  if (quote.notFound) {
    return decline({
      answer: `No ASX price is available for ${ticker}: ${quote.detail}.`,
      reason: quote.detail,
      price_aud: null,
      ticker,
      yahoo_symbol: symbol,
      currency: null,
      exchange: null,
      confidence: 0,
      source: "Yahoo Finance chart API",
      as_of: new Date().toISOString(),
    });
  }
  const price = Number(quote.price.toPrecision(10));
  return answered({
    answer: `${symbol} was last quoted at A$${price} on the ASX${quote.quoted_at ? ` at ${quote.quoted_at}` : ""}, read from Yahoo Finance.`,
    reason: "Yahoo Finance returned an AUD regular-market price whose exchange is ASX.",
    confidence: 0.95,
    price_aud: price,
    ticker,
    yahoo_symbol: symbol,
    currency: quote.currency,
    exchange: quote.exchange,
    quoted_at: quote.quoted_at,
    source: quote.source,
    as_of: new Date().toISOString(),
    evidence_sha256: evidenceHash({ symbol, price, quoted_at: quote.quoted_at, currency: quote.currency, exchange: quote.exchange }),
  });
}

export function asxHealth() {
  return { upstream: "Yahoo Finance chart API", cache_ttl_sec: CACHE_TTL_MS / 1000 };
}

export function _resetAsxCachesForTests() {
  cacheEpoch++;
}
