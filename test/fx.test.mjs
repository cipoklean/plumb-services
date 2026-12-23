import test from "node:test";
import assert from "node:assert/strict";
import { rateHandler, convertHandler, _resetFxCachesForTests, _internals } from "../src/fx.mjs";

const { resolveCurrency } = _internals;

function res(status, body, { json = true } = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => (json ? body : JSON.parse(body)),
    text: async () => (typeof body === "string" ? body : JSON.stringify(body)),
  };
}

// Fixture factory: each source controlled independently.
function fxFetchFactory({ coinbase, kraken, ecb, erapi }) {
  return async (url) => {
    if (url.includes("coinbase.com")) {
      if (!coinbase) throw new Error("coinbase down");
      return res(200, { data: { currency: "USD", rates: coinbase } });
    }
    if (url.includes("kraken.com")) {
      if (!kraken) throw new Error("kraken down");
      return res(200, { error: [], result: kraken });
    }
    if (url.includes("ecb.europa.eu")) {
      if (!ecb) throw new Error("ecb down");
      const rows = Object.entries(ecb).map(([c, r]) => `<Cube currency='${c}' rate='${r}'/>`).join("");
      return res(200, `<xml>${rows}</xml>`, { json: false });
    }
    if (url.includes("er-api.com")) {
      if (!erapi) throw new Error("erapi down");
      return res(200, { result: "success", rates: erapi });
    }
    throw new Error(`unexpected url ${url}`);
  };
}

// Kraken fixture helper: pair entries shaped like the real API.
const krakenPair = (price) => ({ c: [String(price), "1"] });

test.beforeEach(() => _resetFxCachesForTests());

test("fx: ECB EUR-base crossing yields units per USD", async () => {
  // USD per EUR 1.20, GBP per EUR 0.84 -> GBP per USD = 0.84/1.20 = 0.70
  const fx = fxFetchFactory({
    coinbase: null, kraken: null,
    ecb: { USD: 1.2, GBP: 0.84 },
    erapi: null,
  });
  const out = await rateHandler({ currency: "GBP" }, { fxFetch: fx });
  assert.equal(out.signal_status, "ok");
  const ecbSrc = out.sources.find((s) => s.name === "ecb");
  assert.ok(Math.abs(ecbSrc.value - 0.7) < 1e-9, `ecb cross rate ${ecbSrc.value}`);
});

test("fx: Kraken inverse pairs direction (EURUSD inverted, USDCAD not)", async () => {
  const fx = fxFetchFactory({
    coinbase: null,
    kraken: {
      EURUSD: krakenPair(1.25), // USD per EUR -> invert -> 0.8 EUR per USD
      USDCAD: krakenPair(1.4),  // CAD per USD -> as-is
    },
    ecb: null, erapi: null,
  });
  const eur = await rateHandler({ currency: "EUR" }, { fxFetch: fx });
  const eurK = eur.sources.find((s) => s.name === "kraken");
  assert.ok(Math.abs(eurK.value - 0.8) < 1e-9, `inverted EURUSD ${eurK.value}`);
  const cad = await rateHandler({ currency: "CAD" }, { fxFetch: fx });
  const cadK = cad.sources.find((s) => s.name === "kraken");
  assert.ok(Math.abs(cadK.value - 1.4) < 1e-9, `USDCAD as-is ${cadK.value}`);
});

test("fx: median of several sources", async () => {
  const fx = fxFetchFactory({
    coinbase: { EUR: "0.90" },
    kraken: { EURUSD: krakenPair(1 / 0.92) },
    ecb: { USD: 1.0 / 0.94 * 1, GBP: 1 }, // makes EUR/USD = 0.94 via cross: EUR per EUR=1 so EUR implicit
    erapi: { EUR: 0.88 },
  });
  // ECB: units per EUR; USD per EUR = 1/0.94 -> EUR per USD = (1) / (1/0.94) = 0.94
  const out = await rateHandler({ currency: "EUR" }, { fxFetch: fx });
  const vals = out.sources.map((s) => s.value).sort((a, b) => a - b);
  assert.deepEqual(vals.length, 4);
  // median of [0.88, 0.90, 0.92, 0.94] = (0.90+0.92)/2 = 0.91
  assert.ok(Math.abs(out.rate - 0.91) < 1e-9, `median ${out.rate}`);
});

test("fx: tight agreement confidence 0.97", async () => {
  const fx = fxFetchFactory({
    coinbase: { EUR: "0.900" },
    kraken: { EURUSD: krakenPair(1 / 0.901) },
    ecb: { USD: 1 / 0.9005 },
    erapi: { EUR: 0.9002 },
  });
  const out = await rateHandler({ currency: "EUR" }, { fxFetch: fx });
  assert.equal(out.confidence, 0.97);
  assert.equal(out.quorum_agreed, true);
});

test("fx: wide disagreement drops to 0.6 with quorum_agreed false and spread stated", async () => {
  const fx = fxFetchFactory({
    coinbase: { EUR: "0.90" },
    kraken: { EURUSD: krakenPair(1 / 0.99) }, // ~0.99, >1% from median
    ecb: { USD: 1 / 0.93 },
    erapi: { EUR: 0.96 },
  });
  const out = await rateHandler({ currency: "EUR" }, { fxFetch: fx });
  assert.equal(out.confidence, 0.6);
  assert.equal(out.quorum_agreed, false);
  assert.match(out.answer, /spread/i);
});

test("fx: single source yields 0.6 without quorum", async () => {
  const fx = fxFetchFactory({ coinbase: { EUR: "0.91" }, kraken: null, ecb: null, erapi: null });
  const out = await rateHandler({ currency: "EUR" }, { fxFetch: fx });
  assert.equal(out.confidence, 0.6);
  assert.equal(out.quorum_agreed, false);
  assert.match(out.reason, /only one rate source/i);
});

test("fx: moderate agreement within 1% yields 0.85", async () => {
  const fx = fxFetchFactory({
    coinbase: { EUR: "0.900" },
    kraken: { EURUSD: krakenPair(1 / 0.912) }, // 1.33% spread -> within 1% of median but not 0.5%
    ecb: null, erapi: null,
  });
  const out = await rateHandler({ currency: "EUR" }, { fxFetch: fx });
  assert.equal(out.confidence, 0.85);
  assert.equal(out.quorum_agreed, true);
});

test("fx: all sources down is a 503 error", async () => {
  const fx = fxFetchFactory({ coinbase: null, kraken: null, ecb: null, erapi: null });
  await assert.rejects(rateHandler({ currency: "EUR" }, { fxFetch: fx }), (e) => e.http === 503);
});

test("fx: pair forms resolve to the non-USD side", async () => {
  assert.deepEqual(resolveCurrency("USD/EUR"), { currency: "EUR", pairForm: "USD/EUR" });
  assert.equal(resolveCurrency("EUR/USD").currency, "EUR");
  assert.equal(resolveCurrency("EURUSD").currency, "EUR");
  assert.equal(resolveCurrency("usdeur")?.currency ?? resolveCurrency("usdeur").error, "EUR");
  assert.equal(resolveCurrency("eur").currency, "EUR");
  assert.equal(resolveCurrency("euro").currency, "EUR");
  assert.equal(resolveCurrency("Euros").currency, "EUR");
  assert.equal(resolveCurrency("canadian dollar").currency, "CAD");
  assert.equal(resolveCurrency("swedish krona").currency, "SEK");
  assert.equal(resolveCurrency("pound").currency, "GBP");
  assert.equal(resolveCurrency("yen").currency, "JPY");
});

test("fx: crypto codes decline, USD declines", async () => {
  const fx = fxFetchFactory({ coinbase: { EUR: "0.9" }, kraken: null, ecb: null, erapi: null });
  const btc = await rateHandler({ currency: "BTC" }, { fxFetch: fx });
  assert.equal(btc.signal_status, "not_served");
  assert.equal(btc.rate, null);
  const usd = await rateHandler({ currency: "USD" }, { fxFetch: fx });
  assert.equal(usd.signal_status, "not_served");
  assert.match(usd.answer, /1 by definition/);
});

test("fx: convert computes cross rate and applies amount", async () => {
  const fx = fxFetchFactory({
    coinbase: { EUR: "0.9", GBP: "0.8" },
    kraken: null, ecb: null, erapi: null,
  });
  const out = await convertHandler({ from_currency: "USD", to_currency: "EUR", amount: "100" }, { fxFetch: fx });
  assert.equal(out.signal_status, "ok");
  assert.ok(Math.abs(out.converted_amount - 90) < 0.001, `converted ${out.converted_amount}`);
  assert.ok(Math.abs(out.rate - 0.9) < 1e-9);
  // EUR -> GBP: 0.8/0.9 per EUR, amount 90 EUR = 80 GBP
  const eg = await convertHandler({ from_currency: "EUR", to_currency: "GBP", amount: "90" }, { fxFetch: fx });
  assert.ok(Math.abs(eg.converted_amount - 80) < 0.01, `cross ${eg.converted_amount}`);
});

test("fx: amount bounds are 400", async () => {
  const fx = fxFetchFactory({ coinbase: { EUR: "0.9" }, kraken: null, ecb: null, erapi: null });
  for (const amount of ["-5", "abc", "1e16", "NaN", "Infinity"]) {
    await assert.rejects(
      convertHandler({ from_currency: "USD", to_currency: "EUR", amount }, { fxFetch: fx }),
      (e) => e.http === 400,
      `amount ${amount}`,
    );
  }
  const zero = await convertHandler({ from_currency: "USD", to_currency: "EUR", amount: "0" }, { fxFetch: fx });
  assert.equal(zero.converted_amount, 0);
});

test("fx: missing amount defaults to 1; answer is one declarative sentence with source and time", async () => {
  const fx = fxFetchFactory({ coinbase: { EUR: "0.9" }, kraken: null, ecb: null, erapi: null });
  const out = await convertHandler({ from_currency: "USD", to_currency: "EUR" }, { fxFetch: fx });
  assert.equal(out.amount, 1);
  assert.match(out.answer, /^As of \d{4}-\d{2}-\d{2}, /);
  assert.ok(out.evidence_sha256);
  assert.ok(out.attribution.some((a) => a.includes("Exchange Rate API")));
  assert.ok(out.attribution.some((a) => a.includes("European Central Bank")));
});
