// Unit tests for the three new intents: stablecoin peg, address poisoning and
// payment destination. Offline: every upstream answer below is a recorded
// fixture or a value read from the live source, injected through a fake
// fetcher. No network access.

import { test } from "node:test";
import assert from "node:assert/strict";

import { pegHandler, classifyDeviation, normalizeStablecoinInput, _resetPegCachesForTests } from "../src/peg.mjs";
import { poisonHandler, lookalike, _resetPoisonCachesForTests } from "../src/poison.mjs";
import {
  destHandler, keccak256Hex, ensNamehash, toChecksumAddress, checksumStatus, _resetDestCachesForTests,
} from "../src/dest.mjs";
import { normalizeChain, stablecoinSymbol } from "../src/tokens.mjs";

const json = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, json: async () => body });

// --- recorded spot fixtures (read 1 Jan 2027) -------------------------------
const COINBASE = {
  USDC: { data: { amount: "1", base: "USDC", currency: "USD" } },
  USDT: { data: { amount: "0.99875", base: "USDT", currency: "USD" } },
  DAI: { data: { amount: "0.9991830818509237", base: "DAI", currency: "USD" } },
  PYUSD: { data: { amount: "1", base: "PYUSD", currency: "USD" } },
};
const KRAKEN = {
  USDC: { error: [], result: { USDCUSD: { c: ["0.99970000", "30.00000000"] } } },
  USDT: { error: [], result: { USDTUSD: { c: ["0.99874000", "1.0"] } } },
  DAI: { error: [], result: { DAIUSD: { c: ["0.99936000", "1.0"] } } },
  PYUSD: { error: [], result: { PYUSDUSD: { c: ["1.00000000", "1.0"] } } },
  USDE: { error: [], result: { USDEUSD: { c: ["0.99930000", "1.0"] } } },
  FDUSD: { error: ["EQuery:Unknown asset pair"], result: {} },
};

function pegFetcher({ coinbase = COINBASE, kraken = KRAKEN, coinbaseDown = false, krakenDown = false } = {}) {
  return async (url) => {
    const sym = /prices\/([A-Z]+)-USD/.exec(url)?.[1] || /pair=([A-Z]+)USD/.exec(url)?.[1];
    if (url.includes("coinbase")) {
      if (coinbaseDown) return json({ error: "down" }, 503);
      const body = coinbase[sym];
      return body ? json(body) : json({ errors: [{ message: "not found" }] }, 404);
    }
    if (krakenDown) return json({ error: ["down"] }, 503);
    return json(kraken[sym] || { error: ["EQuery:Unknown asset pair"], result: {} });
  };
}

// --- peg --------------------------------------------------------------------

test("peg: thresholds are 50 and 200 basis points", () => {
  assert.equal(classifyDeviation(0), "on_peg");
  assert.equal(classifyDeviation(49.99), "on_peg");
  assert.equal(classifyDeviation(50), "minor_deviation");
  assert.equal(classifyDeviation(200), "minor_deviation");
  assert.equal(classifyDeviation(200.01), "depegged");
});

test("peg: USDC median of Coinbase 1 and Kraken 0.9997", async () => {
  const out = await pegHandler({ stablecoin: "USDC" }, { fetcher: pegFetcher() });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.price_usd, 0.99985);
  assert.equal(out.deviation_bps, 1.5);
  assert.equal(out.peg_status, "on_peg");
  assert.equal(out.sources.length, 2);
  assert.match(out.answer, /0\.999850/);
  assert.match(out.summary, /on_peg/);
});

test("peg: USDT two sources agree within a few bps", async () => {
  const out = await pegHandler({ stablecoin: "usdt" }, { fetcher: pegFetcher() });
  assert.equal(out.stablecoin, "USDT");
  assert.equal(out.price_usd, 0.998745);
  assert.equal(out.deviation_bps, 12.55);
  assert.equal(out.peg_status, "on_peg");
});

test("peg: DAI keeps six decimals after the median", async () => {
  const out = await pegHandler({ stablecoin: "DAI" }, { fetcher: pegFetcher() });
  assert.equal(out.price_usd, 0.999272);
  assert.equal(out.deviation_bps, 7.28);
  assert.equal(String(out.price_usd).split(".")[1].length, 6);
});

test("peg: one source is enough, at lower confidence", async () => {
  const out = await pegHandler({ stablecoin: "USDe" }, { fetcher: pegFetcher() });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.price_usd, 0.9993);
  assert.equal(out.confidence, 0.8);
  assert.equal(out.source, "Kraken");
  assert.equal(out.source_failures[0].source, "Coinbase");
});

test("peg: both sources failing is an explained decline with nulls", async () => {
  const out = await pegHandler({ stablecoin: "FDUSD" }, { fetcher: pegFetcher() });
  assert.equal(out.signal_status, "not_served");
  assert.equal(out.price_usd, null);
  assert.equal(out.deviation_bps, null);
  assert.equal(out.peg_status, "unknown");
  assert.match(out.summary, /null/);
  assert.equal(out.sources.length, 0);
  assert.equal(out.source_failures.length, 2);
});

test("peg: contract resolves to a symbol, wrong chain is a decline", async () => {
  const resolved = normalizeStablecoinInput("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "ethereum");
  assert.equal(resolved.symbol, "USDC");
  assert.equal(resolved.chain, "ethereum");
  const wrong = normalizeStablecoinInput("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "base");
  assert.match(wrong.decline, /on ethereum, not base/);
});

test("peg: unknown symbol and unknown chain decline rather than invent", async () => {
  const unknown = await pegHandler({ stablecoin: "XYZ" }, { fetcher: pegFetcher() });
  assert.equal(unknown.signal_status, "not_served");
  assert.equal(unknown.price_usd, null);
  const chain = await pegHandler({ stablecoin: "USDC", chain: "solana" }, { fetcher: pegFetcher() });
  assert.equal(chain.signal_status, "not_served");
  assert.match(chain.reason, /unsupported chain/);
});

test("peg: alias mapping and chain normalisation", () => {
  assert.equal(stablecoinSymbol("USD Coin"), "USDC");
  assert.equal(stablecoinSymbol("first-digital-usd"), "FDUSD");
  assert.equal(stablecoinSymbol("Ethena USDe"), "USDE");
  assert.equal(normalizeChain("Arbitrum One"), "arbitrum");
  assert.equal(normalizeChain("11155111"), "sepolia");
  assert.equal(normalizeChain("solana"), null);
});

// --- poisoning --------------------------------------------------------------

const VITALIK = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
const LOOKALIKE = "0xD8DA6Bf200000000000000000000000000A96045";
const WALLET = "0x51b0228bd9B8BF78CEDB11Cb485BA9F80cCf4655";

test("poison: the node's own look-alike example compares true", () => {
  const r = lookalike(LOOKALIKE, VITALIK);
  assert.deepEqual(r, { same_first4: true, same_last4: true, different_address: true, lookalike: true });
  assert.equal(lookalike(VITALIK, VITALIK).lookalike, false);
  assert.equal(lookalike("0xd8dA000000000000000000000000000000000001", VITALIK).lookalike, false);
});

test("poison: handler marks the look-alike and lists both signals", async () => {
  const out = await poisonHandler({ address: LOOKALIKE, chain: "ethereum", intended_address: VITALIK }, { fetcher: pegFetcher() });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.poisoned, true);
  assert.equal(out.matched_address, VITALIK);
  assert.ok(out.signals.includes("same_first4:d8da"));
  assert.ok(out.signals.includes("same_last4:6045"));
});

test("poison: identical address is not a look-alike", async () => {
  const out = await poisonHandler({ address: VITALIK, chain: "ethereum", intended_address: VITALIK }, { fetcher: pegFetcher() });
  assert.equal(out.poisoned, false);
  assert.match(out.summary, /intended address itself/);
});

test("poison: nothing to compare is false with a reason", async () => {
  const out = await poisonHandler({ address: VITALIK, chain: "ethereum" }, { fetcher: pegFetcher() });
  assert.equal(out.poisoned, false);
  assert.match(out.summary, /Nothing to compare/);
});

test("poison: wallet scan from a Blockscout-shaped fixture adds look-alike and dust signals", async () => {
  _resetPoisonCachesForTests();
  const fixture = {
    items: [
      { from: { hash: LOOKALIKE }, to: { hash: WALLET }, value: "0" },
      { from: { hash: "0xd8daf5156f66b5353eb4f4a630d8316b06e85045" }, to: { hash: WALLET }, value: "1000000000000" },
      { from: { hash: WALLET }, to: { hash: VITALIK }, value: "1" },
    ],
  };
  const fetcher = async () => json(fixture);
  const out = await poisonHandler({ address: VITALIK, chain: "ethereum", wallet: WALLET }, { fetcher });
  assert.equal(out.poisoned, false);
  assert.equal(out.wallet_scan, "blockscout");
  assert.ok(out.signals.includes(`lookalike_counterparty:${LOOKALIKE.toLowerCase()}`));
  assert.ok(out.signals.includes(`zero_value_transfer:${LOOKALIKE.toLowerCase()}`));
  assert.ok(out.signals.some((s) => s.startsWith("dust_transfer:")));
});

test("poison: Routescan is the fallback when Blockscout fails", async () => {
  _resetPoisonCachesForTests();
  const routescan = {
    status: "1",
    message: "OK",
    result: [
      { from: "0xd8daf5156f66b5353eb4f4a630d8316b06e85045", to: VITALIK, value: "1" },
      { from: LOOKALIKE, to: WALLET, value: "0" },
    ],
  };
  const fetcher = async (url) => (url.includes("blockscout") ? json({}, 403) : json(routescan));
  const out = await poisonHandler({ address: VITALIK, chain: "ethereum", wallet: WALLET }, { fetcher });
  assert.equal(out.wallet_scan, "routescan");
  assert.ok(out.signals.some((s) => s.startsWith("lookalike_counterparty:")));
  assert.ok(out.signals.some((s) => s.startsWith("zero_value_transfer:")));
});

test("poison: a failed scan is named, never fabricated", async () => {
  _resetPoisonCachesForTests();
  const fetcher = async () => json({}, 503);
  const out = await poisonHandler({ address: VITALIK, chain: "ethereum", wallet: WALLET }, { fetcher });
  assert.equal(out.signal_status, "ok");
  assert.ok(out.signals.some((s) => s.startsWith("wallet_scan_unavailable:")));
  assert.equal(out.wallet_scan, "unavailable");
});

test("poison: shortened and malformed addresses are 400s", async () => {
  await assert.rejects(() => poisonHandler({ address: "0xd8dA6BF2", chain: "ethereum" }, { fetcher: pegFetcher() }), /40 hex/);
  await assert.rejects(() => poisonHandler({ address: VITALIK }, { fetcher: pegFetcher() }), /chain is required/);
});

// --- destination ------------------------------------------------------------

const RESOLVER_FIXTURE = "0x000000000000000000000000231b0ee14048e9dccd1d247744d114a4eb5e8e63";
const ADDR_FIXTURE = "0x000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa96045";
const DELEGATION_FIXTURE = "0xef01005a7fc11397e9a8ad41bf10bf13f22b0a63f96f6d";
const USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";

function destFetcher({ code = DELEGATION_FIXTURE, failCode = false } = {}) {
  return async (url, opts = {}) => {
    const body = JSON.parse(opts.body || "{}");
    if (body.method === "eth_getCode") {
      if (failCode) return json({ error: { message: "boom" } }, 500);
      return json({ jsonrpc: "2.0", id: 1, result: code });
    }
    if (body.method === "eth_call") {
      if (body.params[0].data.startsWith("0x0178b8bf")) return json({ jsonrpc: "2.0", id: 1, result: RESOLVER_FIXTURE });
      if (body.params[0].data.startsWith("0x3b3b57de")) return json({ jsonrpc: "2.0", id: 1, result: ADDR_FIXTURE });
    }
    return json({ error: { message: "unexpected" } }, 500);
  };
}

test("dest: keccak and namehash match the published vectors", () => {
  assert.equal(keccak256Hex(""), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert.equal(ensNamehash("vitalik.eth"), "0xee6c4522aab0003e8d14cd40a6af439055fd2577951148c14b6cea9a53475835");
  assert.equal(toChecksumAddress(VITALIK.toLowerCase()), VITALIK);
});

test("dest: checksum status accepts lower case and rejects a bad mixed case", () => {
  assert.deepEqual(checksumStatus(VITALIK.toLowerCase()), { checked: false, valid: true });
  assert.deepEqual(checksumStatus(VITALIK), { checked: true, valid: true });
  const broken = VITALIK.slice(0, 6) + VITALIK.slice(6).toLowerCase();
  assert.equal(checksumStatus(broken).valid, false);
});

test("dest: ENS recipient resolves and matches, 7702 delegation is not a contract", async () => {
  const out = await destHandler({ address: VITALIK, recipient: "vitalik.eth", chain: "ethereum" }, { fetcher: destFetcher() });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.verified, true);
  assert.equal(out.is_contract, false);
  assert.equal(out.resolved_address, VITALIK.toLowerCase());
  assert.equal(out.delegated_to, "0x5a7fc11397e9a8ad41bf10bf13f22b0a63f96f6d");
  assert.equal(out.resolution, "ens");
});

test("dest: a bad checksum is not hidden by a cached answer for the same address", async () => {
  _resetDestCachesForTests();
  const good = await destHandler({ address: VITALIK, recipient: "vitalik.eth", chain: "ethereum" }, { fetcher: destFetcher() });
  assert.equal(good.verified, true);
  const bad = await destHandler({ address: "0xD8dA6BF26964aF9D7eEd9e03E53415D37aA96045", recipient: "vitalik.eth", chain: "ethereum" }, { fetcher: destFetcher() });
  assert.equal(bad.checksum_valid, false);
  assert.equal(bad.verified, false);
});

test("dest: a different address is not verified", async () => {
  const out = await destHandler({ address: "0x000000000000000000000000000000000000dEaD", recipient: "vitalik.eth", chain: "ethereum" }, { fetcher: destFetcher() });
  assert.equal(out.verified, false);
  assert.match(out.summary, /burn address/);
});

test("dest: token sent to its own contract is refused", async () => {
  const out = await destHandler({ address: USDC, recipient: "USDC", chain: "ethereum", asset: "USDC" }, { fetcher: destFetcher({ code: "0x6080604052" }) });
  assert.equal(out.verified, false);
  assert.equal(out.is_contract, true);
  assert.match(out.summary, /contract itself/);
});

test("dest: a plain name cannot be confirmed", async () => {
  const out = await destHandler({ address: VITALIK, recipient: "Alice", chain: "ethereum" }, { fetcher: destFetcher() });
  assert.equal(out.verified, false);
  assert.equal(out.resolved_address, null);
  assert.match(out.summary, /plain name/);
});

test("dest: an RPC failure is an explained decline with nulls", async () => {
  const out = await destHandler({ address: VITALIK, recipient: VITALIK, chain: "ethereum" }, { fetcher: destFetcher({ failCode: true }) });
  assert.equal(out.signal_status, "not_served");
  assert.equal(out.verified, null);
  assert.equal(out.is_contract, null);
  assert.match(out.summary, /chain read failed/);
});

test("dest: unsupported chain declines without a fabricated false", async () => {
  const out = await destHandler({ address: VITALIK, recipient: VITALIK, chain: "solana" }, { fetcher: destFetcher() });
  assert.equal(out.signal_status, "not_served");
  assert.equal(out.verified, null);
});

test("dest: malformed address is a 400", async () => {
  await assert.rejects(() => destHandler({ address: "0x1234", recipient: VITALIK, chain: "ethereum" }, { fetcher: destFetcher() }), /40 hex/);
});

test.after(() => {
  _resetPegCachesForTests();
  _resetPoisonCachesForTests();
  _resetDestCachesForTests();
});
