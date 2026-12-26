import test from "node:test";
import assert from "node:assert/strict";
import { priceHandler, normalizeTicker, _resetAsxCachesForTests } from "../src/asx.mjs";
import { lookupHandler, emailSecurityHandler, normalizeName, normalizeType, _resetDnsCachesForTests } from "../src/dns.mjs";
import { temperatureHandler, parseLocation, _resetWeatherCachesForTests } from "../src/weather.mjs";
import { lookupCompany, normalizeJurisdiction, _resetRegistryCachesForTests } from "../src/registry.mjs";

function res(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  };
}

function yahoo(price = 58.66, { currency = "AUD", exchange = "ASX", symbol = "BHP.AX" } = {}) {
  return {
    chart: {
      result: [{
        meta: { symbol, currency, exchangeName: exchange, fullExchangeName: exchange, regularMarketPrice: price, regularMarketTime: 1798081804 },
      }],
      error: null,
    },
  };
}

function doh(answers = [], status = 0) {
  return { Status: status, Answer: answers, AA: false, TC: false };
}

function gleifRow({ lei = "HWUPKR0MPOU8FGXBT394", name = "Apple Inc.", status = "ACTIVE", country = "US", jurisdiction = "US-CA", registeredAs = "806592" } = {}) {
  return {
    id: lei,
    attributes: {
      lei,
      entity: {
        legalName: { name },
        status,
        jurisdiction,
        registeredAs,
        creationDate: "1977-01-03T00:00:00Z",
        legalAddress: { addressLines: ["1 Apple Park Way"], city: "Cupertino", region: "US-CA", postalCode: "95014", country },
      },
      registration: { initialRegistrationDate: "2012-06-06T15:53:00Z", lastUpdateDate: "2026-03-03T16:34:33Z", status: "ISSUED" },
    },
  };
}

test.beforeEach(() => {
  _resetAsxCachesForTests();
  _resetDnsCachesForTests();
  _resetWeatherCachesForTests();
  _resetRegistryCachesForTests();
});

test("asx: accepts BHP, BHP.AX and ASX:BHP as the same symbol", () => {
  for (const raw of ["BHP", "bhp.ax", "ASX:BHP"]) {
    assert.deepEqual(normalizeTicker(raw), { ticker: "BHP", symbol: "BHP.AX" });
  }
  assert.throws(() => normalizeTicker("BHP US"), /spaces|ASX code/);
  assert.throws(() => normalizeTicker(""), /required/);
});

test("asx: serves an AUD ASX quote and hashes the evidence", async () => {
  const out = await priceHandler({ ticker: "BHP" }, { fetcher: async (url) => {
    assert.match(url, /query1\.finance\.yahoo\.com.*BHP\.AX/);
    return res(200, yahoo());
  } });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.price_aud, 58.66);
  assert.equal(out.currency, "AUD");
  assert.equal(out.exchange, "ASX");
  assert.equal(out.ticker, "BHP");
  assert.match(out.answer, /A\$58\.66/);
  assert.equal(out.evidence_sha256.length, 64);
});

test("asx: falls back to query2 after a transport failure", async () => {
  let calls = 0;
  const out = await priceHandler({ ticker: "CBA" }, { fetcher: async (url) => {
    calls++;
    if (url.includes("query1")) throw new Error("query1 down");
    return res(200, yahoo(170.12, { symbol: "CBA.AX" }));
  } });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.price_aud, 170.12);
  assert.equal(calls, 2);
});

test("asx: unknown ticker is a clear decline, not an error", async () => {
  const out = await priceHandler({ ticker: "NOPE" }, { fetcher: async () => res(404, { chart: { result: null, error: { code: "Not Found", description: "No data found, symbol may be delisted" } } }) });
  assert.equal(out.signal_status, "not_served");
  assert.equal(out.price_aud, null);
  assert.match(out.answer, /No ASX price/);
});

test("asx: a non-AUD or non-ASX listing is declined", async () => {
  const out = await priceHandler({ ticker: "AAPL" }, { fetcher: async () => res(200, yahoo(190, { currency: "USD", exchange: "NMS", symbol: "AAPL" })) });
  assert.equal(out.signal_status, "not_served");
  assert.match(out.reason, /not an ASX AUD quote/);
});

test("asx: both Yahoo hosts failing is a 503", async () => {
  await assert.rejects(
    () => priceHandler({ ticker: "BHP" }, { fetcher: async () => { throw new Error("network down"); } }),
    (e) => e.http === 503,
  );
});

test("dns: A lookup returns records and has_record true", async () => {
  const out = await lookupHandler({ name: "example.com", record_type: "a" }, { fetcher: async (url) => {
    assert.match(url, /dns\.google\/resolve/);
    assert.match(url, /type=A/);
    return res(200, doh([{ name: "example.com.", type: 1, TTL: 300, data: "93.184.216.34" }]));
  } });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.has_record, true);
  assert.equal(out.record_type, "A");
  assert.equal(out.records[0].data, "93.184.216.34");
  assert.equal(out.dns_status_name, "NOERROR");
});

test("dns: NXDOMAIN is an ok answer with has_record false", async () => {
  const out = await lookupHandler({ name: "missing.example", record_type: "AAAA" }, { fetcher: async () => res(200, doh(null, 3)) });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.has_record, false);
  assert.equal(out.dns_status_name, "NXDOMAIN");
});

test("dns: falls back to Cloudflare on a Google failure", async () => {
  const out = await lookupHandler({ name: "example.com", record_type: "MX" }, { fetcher: async (url) => {
    if (url.includes("dns.google")) throw new Error("google down");
    assert.match(url, /cloudflare-dns\.com/);
    return res(200, doh([{ name: "example.com", type: 15, TTL: 60, data: "0 ." }]));
  } });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.source, "Cloudflare DNS");
  assert.equal(out.has_record, true);
});

test("dns: both resolvers failing is a 503", async () => {
  await assert.rejects(
    () => lookupHandler({ name: "example.com", record_type: "A" }, { fetcher: async () => { throw new Error("offline"); } }),
    (e) => e.http === 503,
  );
});

test("dns: rejects an unsupported record type and a malformed name", () => {
  assert.throws(() => normalizeType("BOGUS"), /unsupported/);
  assert.throws(() => normalizeName("not a name"), /valid DNS name/);
  assert.throws(() => normalizeName(""), /required/);
});

test("email security: NOERROR is lookup_ok true even with no answer records", async () => {
  const out = await emailSecurityHandler({ domain: "example.com", record_type: "TXT" }, { fetcher: async () => res(200, doh(null, 0)) });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.lookup_ok, true);
  assert.equal(out.has_record, false);
  assert.match(out.reason, /NOERROR/);
});

test("email security: NXDOMAIN is lookup_ok false and DMARC maps to _dmarc TXT", async () => {
  const out = await emailSecurityHandler({ domain: "missing.example", record_type: "DMARC" }, { fetcher: async (url) => {
    assert.match(url, /name=_dmarc\.missing\.example/);
    assert.match(url, /type=TXT/);
    return res(200, doh(null, 3));
  } });
  assert.equal(out.lookup_ok, false);
  assert.equal(out.record_type, "DMARC");
  assert.equal(out.dns_record_type, "TXT");
  assert.equal(out.name, "_dmarc.missing.example");
});

test("weather: city is geocoded and the resolved place is returned", async () => {
  let calls = 0;
  const out = await temperatureHandler({ location: "London" }, { fetcher: async (url) => {
    calls++;
    if (url.includes("geocoding-api")) {
      return res(200, { results: [{ name: "London", admin1: "England", country: "United Kingdom", country_code: "GB", latitude: 51.50853, longitude: -0.12574 }] });
    }
    assert.match(url, /api\.open-meteo\.com\/v1\/forecast/);
    return res(200, { current: { time: "2026-12-26T22:00", temperature_2m: 7.4 }, current_units: { temperature_2m: "°C" }, timezone: "Europe/London", utc_offset_seconds: 0 });
  } });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.temperature_c, 7.4);
  assert.equal(out.resolved_place, "London, England, United Kingdom");
  assert.equal(calls, 2);
  assert.equal(out.evidence_sha256.length, 64);
});

test("weather: latitude,longitude bypasses geocoding", async () => {
  const loc = parseLocation("51.5074,-0.1278");
  assert.deepEqual(loc, { kind: "coordinates", latitude: 51.5074, longitude: -0.1278 });
  const out = await temperatureHandler({ location: "51.5074,-0.1278" }, { fetcher: async (url) => {
    if (url.includes("geocoding-api")) throw new Error("geocoding must not be called");
    return res(200, { current: { time: "2026-12-26T22:00", temperature_2m: 7.4 }, current_units: { temperature_2m: "°C" } });
  } });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.requested_location, "51.5074,-0.1278");
  assert.equal(out.resolved_place, "51.5074, -0.1278");
});

test("weather: unknown city is a clear decline", async () => {
  const out = await temperatureHandler({ location: "Not A Real City 12345" }, { fetcher: async () => res(200, { results: [] }) });
  assert.equal(out.signal_status, "not_served");
  assert.equal(out.temperature_c, null);
  assert.match(out.answer, /No place matched/);
});

test("weather: upstream failure is a 503 and invalid coordinates are 400", async () => {
  await assert.rejects(
    () => temperatureHandler({ location: "London" }, { fetcher: async () => { throw new Error("offline"); } }),
    (e) => e.http === 503,
  );
  assert.throws(() => parseLocation("91,0"), /latitude/);
  assert.throws(() => parseLocation(""), /required/);
});

test("registry: exact legal name and country return the active GLEIF record", async () => {
  const out = await lookupCompany({ company: "Apple Inc", jurisdiction: "United States" }, { fetcher: async (url) => {
    assert.match(url, /filter%5Bentity\.legalName%5D=Apple\+Inc/);
    assert.match(url, /filter%5Bentity\.legalAddress\.country%5D=US/);
    return res(200, { data: [gleifRow()], meta: { pagination: { total: 1 } } });
  } });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.legal_name, "Apple Inc.");
  assert.equal(out.active, true);
  assert.equal(out.registration_id, "806592");
  assert.equal(out.jurisdiction, "US-CA");
  assert.equal(out.incorporated, "1977-01-03T00:00:00Z");
});

test("registry: common legal-form abbreviations match the registered name", async () => {
  const out = await lookupCompany({ company: "Siemens AG", jurisdiction: "DE" }, { fetcher: async () => res(200, {
    data: [gleifRow({ lei: "W38RGI023J3WT1HWRP32", name: "Siemens Aktiengesellschaft", country: "DE", jurisdiction: "DE", registeredAs: "HRB 6684" })],
  }) });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.legal_name, "Siemens Aktiengesellschaft");
  assert.equal(out.active, true);
});

test("registry: an inactive GLEIF entity returns active false", async () => {
  const out = await lookupCompany({ company: "Apple Inc.", jurisdiction: "US" }, { fetcher: async () => res(200, { data: [gleifRow({ status: "INACTIVE" })] }) });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.active, false);
  assert.match(out.answer, /not active/);
});

test("registry: a 20-character LEI is fetched directly", async () => {
  const out = await lookupCompany({ company: "529900T8BM49AURSDO55", jurisdiction: "FI" }, { fetcher: async (url) => {
    assert.match(url, /\/lei-records\/529900T8BM49AURSDO55$/);
    return res(200, { data: gleifRow({ lei: "529900T8BM49AURSDO55", name: "Ubisecure Oy", country: "FI", jurisdiction: "FI", registeredAs: "1748721-4" }) });
  } });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.lei, "529900T8BM49AURSDO55");
  assert.equal(out.active, true);
});

test("registry: no record or ambiguous records are explained declines", async () => {
  const none = await lookupCompany({ company: "Nope Ltd", jurisdiction: "US" }, { fetcher: async () => res(200, { data: [] }) });
  assert.equal(none.signal_status, "not_served");
  assert.equal(none.active, null);
  const ambiguous = await lookupCompany({ company: "Apple", jurisdiction: "US" }, { fetcher: async () => res(200, { data: [gleifRow(), gleifRow({ lei: "OTHER", name: "Apple Operations" })] }) });
  assert.equal(ambiguous.signal_status, "not_served");
  assert.match(ambiguous.reason, /none matched the full legal name/);
});

test("registry: GLEIF failure is a 503 and bad jurisdiction is a 400", async () => {
  await assert.rejects(
    () => lookupCompany({ company: "Apple Inc.", jurisdiction: "US" }, { fetcher: async () => { throw new Error("offline"); } }),
    (e) => e.http === 503,
  );
  assert.throws(() => normalizeJurisdiction("Atlantis"), /unsupported jurisdiction/);
  assert.deepEqual(normalizeJurisdiction("us-ca"), { country: "US", jurisdiction: "US-CA" });
});
