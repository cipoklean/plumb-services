// peg.mjs — STABLECOIN_PEG_VERIFY_GENERAL. Reads public spot prices from
// Coinbase and Kraken in parallel and reports the median against a $1 peg.
// No key, no invented value: if both sources fail the answer is an explained
// decline with null scored fields and peg_status "unknown".

import { answered, decline, badInput, fetchWithRetry, ttlCache, evidenceHash } from "./common.mjs";
import {
  normalizeChain,
  stablecoinSymbol,
  symbolForContract,
  chainForContract,
  contractFor,
  isAddress,
  STABLECOIN_SYMBOLS,
} from "./tokens.mjs";

const CACHE = ttlCache();
const CACHE_TTL_MS = 60_000;
let cacheEpoch = 0;

export function classifyDeviation(deviationBps) {
  if (deviationBps < 50) return "on_peg";
  if (deviationBps <= 200) return "minor_deviation";
  return "depegged";
}

export function normalizeStablecoinInput(raw, chainRaw) {
  if (typeof raw !== "string" || !raw.trim()) {
    throw badInput("stablecoin is required: a symbol such as USDC, USDT, DAI, PYUSD, FDUSD or USDe, or a contract address");
  }
  const value = raw.trim();
  if (value.length > 128) throw badInput("stablecoin must be at most 128 characters");
  if (/[\u0000-\u001f\u007f]/.test(value)) throw badInput("stablecoin contains control characters");

  let chain = null;
  if (chainRaw != null && String(chainRaw).trim() !== "") {
    chain = normalizeChain(String(chainRaw));
    if (!chain) return { decline: `unsupported chain "${String(chainRaw).trim()}"`, requestedChain: String(chainRaw).trim() };
  }

  if (isAddress(value)) {
    const address = value.toLowerCase();
    const globalChain = chainForContract(address);
    const globalSymbol = globalChain ? symbolForContract(globalChain, address) : null;
    if (!globalChain || !globalSymbol) {
      return { decline: `contract ${value} is not in the known stablecoin registry`, contract: value, requestedChain: rawChain(chainRaw) };
    }
    if (chain && globalChain !== chain) {
      return { decline: `contract ${value} is on ${globalChain}, not ${chain}`, contract: value, requestedChain: rawChain(chainRaw) };
    }
    const symbol = symbolForContract(chain || globalChain, address);
    if (!symbol) {
      return { decline: `contract ${value} is not a known stablecoin on ${chain || globalChain}`, contract: value, requestedChain: rawChain(chainRaw) };
    }
    return { symbol, chain: chain || globalChain, contract: contractFor(chain || globalChain, symbol) };
  }

  const symbol = stablecoinSymbol(value);
  if (!symbol) {
    return { decline: `"${value}" is not a supported stablecoin symbol`, requestedChain: rawChain(chainRaw) };
  }
  const contract = chain ? contractFor(chain, symbol) : null;
  return { symbol, chain, contract };
}

const rawChain = (v) => (v == null || String(v).trim() === "" ? null : String(v).trim());

async function coinbasePrice(symbol, fetcher) {
  const res = await fetcher(`https://api.coinbase.com/v2/prices/${symbol}-USD/spot`, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const body = await res.json();
  if (body?.data?.currency && body.data.currency !== "USD") throw new Error(`currency ${body.data.currency}, not USD`);
  const price = Number(body?.data?.amount);
  if (!Number.isFinite(price) || price <= 0) throw new Error("no usable amount");
  return { source: "Coinbase", price_usd: price };
}

async function krakenPrice(symbol, fetcher) {
  const res = await fetcher(`https://api.kraken.com/0/public/Ticker?pair=${symbol}USD`, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const body = await res.json();
  if (Array.isArray(body?.error) && body.error.length) throw new Error(String(body.error[0]).slice(0, 120));
  const rows = Object.entries(body?.result || {});
  const row = rows.find(([pair]) => {
    const p = pair.replace(/^X/, "");
    return p.startsWith(symbol) && p.endsWith("USD");
  }) || rows[0];
  const price = Number(row?.[1]?.c?.[0]);
  if (!Number.isFinite(price) || price <= 0) throw new Error("no usable last-trade price");
  return { source: "Kraken", price_usd: price };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

export async function pegHandler(params, { fetcher = fetchWithRetry } = {}) {
  const input = normalizeStablecoinInput(params.stablecoin, params.chain);
  if (input.decline) {
    return decline({
      answer: `${input.decline}, so no peg price was measured.`,
      reason: input.decline,
      price_usd: null,
      deviation_bps: null,
      peg_status: "unknown",
      summary: `${input.decline}; price_usd and deviation_bps are null because no source was read.`,
      stablecoin: params.stablecoin ?? null,
      chain: input.requestedChain,
      confidence: 0,
      source: null,
      as_of: new Date().toISOString(),
    });
  }

  const { symbol, chain, contract } = input;
  const cacheKey = `${cacheEpoch}:${symbol}:${chain || "any"}`;
  const hit = CACHE.get(cacheKey);
  if (hit) return hit;

  const settled = await Promise.allSettled([coinbasePrice(symbol, fetcher), krakenPrice(symbol, fetcher)]);
  const ok = [];
  const failed = [];
  settled.forEach((s, i) => {
    if (s.status === "fulfilled" && s.value.price_usd > 0 && s.value.price_usd <= 1000) ok.push(s.value);
    else failed.push({ source: i === 0 ? "Coinbase" : "Kraken", error: String(s.status === "rejected" ? s.reason?.message || s.reason : "out-of-range price").slice(0, 160) });
  });

  if (!ok.length) {
    const reason = `Coinbase and Kraken both failed for ${symbol}: ${failed.map((f) => `${f.source} ${f.error}`).join("; ")}`;
    const out = decline({
      answer: `No USD spot price for ${symbol} was available from Coinbase or Kraken, so its peg could not be measured.`,
      reason,
      price_usd: null,
      deviation_bps: null,
      peg_status: "unknown",
      summary: `Both public price sources failed, so price_usd and deviation_bps are null and peg_status is unknown.`,
      stablecoin: symbol,
      chain,
      contract: contract || null,
      sources: [],
      source_failures: failed,
      confidence: 0,
      source: "Coinbase, Kraken",
      as_of: new Date().toISOString(),
    });
    CACHE.set(cacheKey, out, CACHE_TTL_MS);
    return out;
  }

  const price = Number(median(ok.map((s) => s.price_usd)).toFixed(6));
  const deviation_bps = Number((Math.abs(price - 1) * 10_000).toFixed(2));
  const peg_status = classifyDeviation(deviation_bps);
  const direction = price === 1 ? "at" : price < 1 ? "below" : "above";
  const spreadBps = ok.length > 1 ? Math.abs(ok[0].price_usd - ok[1].price_usd) * 10_000 : null;
  const confidence = ok.length === 1 ? 0.8 : spreadBps <= 5 ? 0.97 : spreadBps <= 20 ? 0.9 : 0.8;
  const sourceText = ok.length === 1 ? `${ok[0].source} alone` : ok.map((s) => s.source).join(" and ");

  const out = answered({
    answer: `${symbol} trades at $${price.toFixed(6)}, ${deviation_bps.toFixed(2)} bps ${direction} its $1 peg (${peg_status}), from the median of ${sourceText} spot prices.`,
    reason: `Median of ${ok.map((s) => `${s.source} $${s.price_usd}`).join(", ")}; deviation is the absolute distance from $1 in basis points.`,
    confidence,
    price_usd: price,
    deviation_bps,
    peg_status,
    summary: `${symbol} is at $${price.toFixed(6)}, ${deviation_bps.toFixed(2)} bps ${direction} $1, so peg_status is ${peg_status}${failed.length ? `; ${failed.map((f) => f.source).join(" and ")} did not answer` : ""}.`,
    stablecoin: symbol,
    chain,
    contract: contract || null,
    sources: ok.map((s) => ({ ...s, price_usd: Number(s.price_usd.toFixed(6)) })),
    source_failures: failed,
    source: ok.map((s) => s.source).join(", "),
    as_of: new Date().toISOString(),
    evidence_sha256: evidenceHash({ symbol, chain, price, deviation_bps, peg_status, sources: ok }),
  });
  CACHE.set(cacheKey, out, CACHE_TTL_MS);
  return out;
}

export function pegHealth() {
  return { upstreams: ["Coinbase spot", "Kraken ticker"], cache_ttl_sec: CACHE_TTL_MS / 1000, supported: STABLECOIN_SYMBOLS };
}

export function _resetPegCachesForTests() {
  cacheEpoch++;
}
