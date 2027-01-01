// poison.mjs — ADDRESS_POISONING_DETECTION_GENERAL. The scored decision is a
// strict prefix/suffix comparison: a look-alike shares the first four and last
// four hex characters of the intended address but is a different address. A
// wallet scan is best-effort and only adds evidence to `signals`.

import { answered, decline, badInput, fetchWithRetry, ttlCache, evidenceHash } from "./common.mjs";
import { CHAINS, normalizeChain } from "./tokens.mjs";

const CACHE = ttlCache();
const CACHE_TTL_MS = 60_000;
let cacheEpoch = 0;

const DUST_WEI = 10_000_000_000_000n; // 0.00001 native units
const MAX_SIGNALS = 25;
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

export function normalizeAddress(raw, label = "address") {
  if (typeof raw !== "string" || !raw.trim()) throw badInput(`${label} is required as a 0x-prefixed 20-byte address`);
  const value = raw.trim();
  if (!ADDRESS_RE.test(value)) throw badInput(`${label} must be exactly 0x followed by 40 hex characters; shortened addresses are refused`);
  return value;
}

export function lookalike(a, b) {
  const x = a.toLowerCase().slice(2);
  const y = b.toLowerCase().slice(2);
  return {
    same_first4: x.slice(0, 4) === y.slice(0, 4),
    same_last4: x.slice(-4) === y.slice(-4),
    different_address: x !== y,
    lookalike: x !== y && x.slice(0, 4) === y.slice(0, 4) && x.slice(-4) === y.slice(-4),
  };
}

async function blockscoutTx(wallet, chain, fetcher) {
  const base = CHAINS[chain]?.blockscout;
  if (!base) throw new Error(`no Blockscout instance for ${chain}`);
  const res = await fetcher(`${base}/api/v2/addresses/${wallet}/transactions`, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`Blockscout HTTP ${res.status}`);
  const body = await res.json();
  if (!Array.isArray(body?.items)) throw new Error("Blockscout returned no items array");
  return body.items.map((x) => ({ from: x?.from?.hash || null, to: x?.to?.hash || null, value: String(x?.value ?? "0") }));
}

async function routescanTx(wallet, chain, fetcher) {
  const id = CHAINS[chain]?.id;
  if (id !== 1) throw new Error(`no keyless Routescan instance for ${chain}`);
  const url = `https://api.routescan.io/v2/network/mainnet/evm/1/etherscan/api?${new URLSearchParams({
    module: "account", action: "txlist", address: wallet, page: "1", offset: "50", sort: "desc",
  })}`;
  const res = await fetcher(url, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`Routescan HTTP ${res.status}`);
  const body = await res.json();
  if (String(body?.status) !== "1" || !Array.isArray(body?.result)) {
    throw new Error(`Routescan: ${String(body?.message || "no result").slice(0, 120)}`);
  }
  return body.result.map((x) => ({ from: x?.from || null, to: x?.to || null, value: String(x?.value ?? "0") }));
}

function bigintOrNull(v) {
  try { return BigInt(String(v)); } catch { return null; }
}

export async function poisonHandler(params, { fetcher = fetchWithRetry } = {}) {
  const address = normalizeAddress(params.address, "address");
  if (params.chain == null || String(params.chain).trim() === "") throw badInput("chain is required, for example ethereum or base");
  const chain = normalizeChain(String(params.chain));
  if (!chain) {
    return decline({
      answer: `Chain "${String(params.chain).trim()}" is not supported, so the address was not checked.`,
      reason: `unsupported chain "${String(params.chain).trim()}"`,
      poisoned: null,
      matched_address: null,
      signals: [],
      summary: `No check was made because the chain is not recognised.`,
      address,
      intended_address: params.intended_address ?? null,
      wallet: params.wallet ?? null,
      chain: String(params.chain).trim(),
      confidence: 0,
      source: null,
      as_of: new Date().toISOString(),
    });
  }

  const intended = params.intended_address != null && String(params.intended_address).trim() !== ""
    ? normalizeAddress(String(params.intended_address), "intended_address")
    : null;
  const wallet = params.wallet != null && String(params.wallet).trim() !== ""
    ? normalizeAddress(String(params.wallet), "wallet")
    : null;

  const cacheKey = `${cacheEpoch}:${chain}:${address}:${intended || "-"}:${wallet || "-"}`;
  const hit = CACHE.get(cacheKey);
  if (hit) return hit;

  const signals = [];
  const comparison = intended ? lookalike(address, intended) : null;
  if (comparison) {
    if (comparison.same_first4) signals.push(`same_first4:${address.slice(2, 6).toLowerCase()}`);
    if (comparison.same_last4) signals.push(`same_last4:${address.slice(-4).toLowerCase()}`);
    if (comparison.different_address) signals.push("different_address");
    if (!comparison.lookalike) signals.push("not_a_lookalike");
  }
  const poisoned = comparison ? comparison.lookalike : false;

  let scan = null;
  let matched_counterparty = null;
  if (wallet) {
    let txs = null;
    const errors = [];
    try {
      txs = await blockscoutTx(wallet, chain, fetcher);
      scan = "blockscout";
    } catch (e) {
      errors.push(`Blockscout: ${String(e?.message || e).slice(0, 120)}`);
      try {
        txs = await routescanTx(wallet, chain, fetcher);
        scan = "routescan";
      } catch (e2) {
        errors.push(`Routescan: ${String(e2?.message || e2).slice(0, 120)}`);
      }
    }
    if (!txs) {
      signals.push(`wallet_scan_unavailable:${errors.join(" | ").slice(0, 240)}`);
    } else {
      const reference = intended || address;
      for (const tx of txs) {
        if (signals.length >= MAX_SIGNALS) break;
        const from = tx.from ? tx.from.toLowerCase() : null;
        const to = tx.to ? tx.to.toLowerCase() : null;
        const counterparty = from === wallet.toLowerCase() ? to : from;
        if (!counterparty || counterparty === wallet.toLowerCase()) continue;
        if (counterparty !== reference.toLowerCase() && lookalike(counterparty, reference).lookalike) {
          signals.push(`lookalike_counterparty:${counterparty}`);
          if (!matched_counterparty) matched_counterparty = counterparty;
        }
        const value = bigintOrNull(tx.value);
        if (value === 0n) signals.push(`zero_value_transfer:${counterparty}`);
        else if (value !== null && value > 0n && value <= DUST_WEI) signals.push(`dust_transfer:${counterparty}:${value.toString()}`);
      }
      if (!txs.length) signals.push("wallet_scan_empty:no recent transactions");
    }
  }

  const matched_address = intended || matched_counterparty || null;
  const uniqueSignals = [...new Set(signals)].slice(0, MAX_SIGNALS);

  let summary;
  if (comparison) {
    summary = comparison.lookalike
      ? `${address} shares the first four (${address.slice(2, 6)}) and last four (${address.slice(-4)}) characters with the intended address ${intended} but is a different address, so it is a poisoning look-alike.`
      : comparison.different_address
        ? `${address} does not share both the first four and last four characters with the intended address ${intended}, so it is not a look-alike.`
        : `${address} is the intended address itself, so it is not a look-alike.`;
  } else if (wallet) {
    summary = `No intended address was supplied, so the scored comparison is false; the wallet scan produced ${uniqueSignals.length} signal${uniqueSignals.length === 1 ? "" : "s"}${uniqueSignals.length ? ` (${uniqueSignals.slice(0, 3).join(", ")})` : ""}.`;
  } else {
    summary = "Nothing to compare: no intended_address and no wallet were supplied, so the address cannot be a look-alike.";
  }
  if (wallet && scan) summary += ` Wallet history read from ${scan}.`;

  const confidence = comparison ? 0.99 : wallet ? 0.8 : 0.6;
  const out = answered({
    answer: summary,
    reason: comparison
      ? "Case-insensitive comparison of the first four and last four hex characters."
      : "The scored field only marks a look-alike of a supplied intended address; without one it is false by definition.",
    confidence,
    poisoned,
    matched_address,
    signals: uniqueSignals,
    summary,
    address,
    intended_address: intended,
    wallet,
    chain,
    wallet_scan: wallet ? (scan || "unavailable") : null,
    source: scan || (comparison ? "address comparison" : null),
    as_of: new Date().toISOString(),
    evidence_sha256: evidenceHash({ address, intended, wallet, chain, poisoned, signals: uniqueSignals }),
  });
  CACHE.set(cacheKey, out, CACHE_TTL_MS);
  return out;
}

export function poisonHealth() {
  return { upstreams: ["Blockscout address transactions", "Routescan txlist fallback"], cache_ttl_sec: CACHE_TTL_MS / 1000 };
}

export function _resetPoisonCachesForTests() {
  cacheEpoch++;
}
