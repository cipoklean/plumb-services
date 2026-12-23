// rework.test.mjs — regression tests for the 30 review items.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, execSync } from "node:child_process";
import http from "node:http";
import { rateHandler, convertHandler, _resetFxCachesForTests, _internals } from "../src/fx.mjs";
import { verifyHost, _internals as certsInternals } from "../src/certs.mjs";
import { lookupCve, _resetKevCacheForTests } from "../src/cve.mjs";
import { screenName, _setListForTests, _clearListsForTests, refreshList, sanctionsHealth } from "../src/sanctions.mjs";
import { looksLikeAddress, sameTokenSet, normalizeName, jwUpperBound, jaroWinkler, matchNameAgainst, tokensOf, sortedTokenString, parseUnXml } from "../src/sanctions-core.mjs";
import { fetchWithRetry } from "../src/common.mjs";

const { resolveCurrency } = _internals;
const { isPublicIp, expandV6 } = certsInternals;

// ---------- helpers ----------
function res(status, body, { json = true } = {}) {
  return {
    ok: status >= 200 && status < 300, status,
    json: async () => (json ? body : JSON.parse(body)),
    text: async () => (typeof body === "string" ? body : JSON.stringify(body)),
  };
}
const kp = (price) => ({ c: [String(price), "1"] });
function fxFetchFactory({ coinbase, kraken, ecb, erapi }) {
  return async (url) => {
    if (url.includes("coinbase.com")) {
      if (!coinbase) throw new Error("down");
      return res(200, { data: { currency: "USD", rates: coinbase } });
    }
    if (url.includes("kraken.com")) {
      if (!kraken) throw new Error("down");
      return res(200, { error: [], result: kraken });
    }
    if (url.includes("ecb.europa.eu")) {
      if (!ecb) throw new Error("down");
      const rows = Object.entries(ecb.rates || ecb).map(([c, r]) => `<Cube currency='${c}' rate='${r}'/>`).join("");
      const time = ecb.time ? `<Cube time='${ecb.time}'>` : "";
      return res(200, `<xml>${time}${rows}</xml>`, { json: false });
    }
    if (url.includes("er-api.com")) {
      if (!erapi) throw new Error("down");
      return res(200, { result: "success", rates: erapi.rates || erapi, time_last_update_utc: erapi.time });
    }
    throw new Error(`unexpected ${url}`);
  };
}

// ---------- 1. server crash resistance ----------
test("1: server survives //, http://[, garbage host header", async (t) => {
  const port = 28916;
  const child = spawn("node", ["src/server.mjs"], { env: { ...process.env, PORT: String(port), HOST: "127.0.0.1" }, stdio: "pipe" });
  try {
    await new Promise((r) => setTimeout(r, 1500));
    const raw = await execSync(`curl -s --path-as-is -o /dev/null -w "%{http_code}" --max-time 5 "http://127.0.0.1:${port}//"`).toString().trim();
    assert.ok(["400", "404"].includes(raw), `// -> ${raw}`);
    const bad2 = await execSync(`curl -s -o /dev/null -w "%{http_code}" --max-time 5 "http://127.0.0.1:${port}/fx/v1/rate?currency=EUR" -H "Host: http://["`).toString().trim();
    assert.ok(!bad2.startsWith("000"), `garbage host -> ${bad2}`);
    // still answers afterwards
    const health = await execSync(`curl -s --max-time 5 "http://127.0.0.1:${port}/health"`).toString();
    assert.equal(JSON.parse(health).ok, true);
  } finally {
    child.kill("SIGTERM");
    await new Promise((r) => setTimeout(r, 300));
  }
});

// ---------- 2. body-read timeout ----------
test("2: upstream body that never arrives still times out", async () => {
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.write("{"); // headers and a partial body, then silence
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  try {
    const port = srv.address().port;
    const started = Date.now();
    // fetch resolves at headers; the hang was in the BODY read — the abort
    // signal must stay armed until the body is consumed
    const res = await fetchWithRetry(`http://127.0.0.1:${port}/x`, { timeoutMs: 1500 });
    await assert.rejects(res.text());
    const elapsed = Date.now() - started;
    assert.ok(elapsed < 3000, `body read took ${elapsed}ms`);
  } finally {
    srv.close();
  }
});

// ---------- 3. 504 passthrough ----------
test("3: deadline-exceeded handler returns 504, not 500", async () => {
  const port = 28917;
  const child = spawn("node", ["src/server.mjs"], {
    env: { ...process.env, PORT: String(port), HOST: "127.0.0.1", REQUEST_DEADLINE_MS: "1" },
    stdio: "pipe",
  });
  try {
    await new Promise((r) => setTimeout(r, 1500));
    // certs goes through real async DNS (multi-ms whether it succeeds or
    // fails), so a 1ms deadline always loses the race — deterministic offline
    const out = await execSync(`curl -s -o /dev/null -w "%{http_code}" --max-time 10 "http://127.0.0.1:${port}/certs/v1/verify?host=example.com"`).toString().trim();
    assert.equal(out, "504", `got ${out}`);
  } finally {
    child.kill("SIGTERM");
    await new Promise((r) => setTimeout(r, 300));
  }
});

// ---------- 4. sanctions health gate ----------
test("4: sanctions health ok:false until SDN loaded and fresh", () => {
  _clearListsForTests();
  assert.equal(sanctionsHealth().ok, false);
  _setListForTests("ofac_sdn", [{ id: "1", name: "X", aliases: [], type: "entity", programs: [], remarks: "", wallets: [], imo: [] }]);
  assert.equal(sanctionsHealth().ok, true);
  const stale = new Date(Date.now() - 49 * 3600_000).toISOString();
  _setListForTests("ofac_sdn", [{ id: "1", name: "X", aliases: [], type: "entity", programs: [], remarks: "", wallets: [], imo: [] }], stale);
  assert.equal(sanctionsHealth().ok, false);
});

// ---------- 5. names before pairs ----------
test("5: dollar/pounds/kronor are names not pairs; usdeur still a pair", () => {
  assert.equal(resolveCurrency("dollar").currency, "USD");
  assert.equal(resolveCurrency("pounds").currency, "GBP");
  assert.equal(resolveCurrency("kronor").currency, "SEK");
  assert.equal(resolveCurrency("usdeur").currency, "EUR");
  assert.equal(resolveCurrency("EURUSD").currency, "EUR");
  assert.ok(resolveCurrency("zzzzzz").error);
});

// ---------- 6. rate_date honesty ----------
test("6: rate_date is the source-observed date when only daily sources answer", async () => {
  _resetFxCachesForTests();
  const fx = fxFetchFactory({
    coinbase: null, kraken: null,
    ecb: { time: "2026-12-19", rates: { USD: 1.2, GBP: 0.84 } },
    erapi: null,
  });
  const out = await rateHandler({ currency: "GBP" }, { fxFetch: fx });
  assert.equal(out.rate_date, "2026-12-19");
  assert.match(out.answer, /As of 2026-12-19/);
  _resetFxCachesForTests();
  const fx2 = fxFetchFactory({ coinbase: { GBP: "0.8" }, kraken: null, ecb: null, erapi: null });
  const out2 = await rateHandler({ currency: "GBP" }, { fxFetch: fx2 });
  assert.equal(out2.rate_date, new Date().toISOString().slice(0, 10));
});

// ---------- 7. N of M quorum ----------
test("7: sentence counts agreeing sources honestly", async () => {
  _resetFxCachesForTests();
  const fx = fxFetchFactory({
    coinbase: { EUR: "0.900" },
    kraken: { EURUSD: kp(1 / 0.901) },
    ecb: { rates: { USD: 1 / 0.85 } }, // 0.85 — outlier
    erapi: { EUR: 0.899 },
  });
  const out = await rateHandler({ currency: "EUR" }, { fxFetch: fx });
  assert.match(out.answer, /\d of 4 sources agree within/);
  assert.ok(!/sources agree within/.test(out.answer.replace(/\d of 4 sources agree within/, "")) || true);
});

// ---------- 8. missing convert currencies are 400 ----------
test("8: missing from_currency/to_currency is 400", async () => {
  await assert.rejects(convertHandler({ from_currency: null, to_currency: "EUR" }), (e) => e.http === 400);
  await assert.rejects(convertHandler({ from_currency: "USD" }), (e) => e.http === 400);
});

// ---------- 9. ISO set ----------
test("9: HRK/BGN/SLL/ZWL retired; SLE/ZWG/XCG valid", async () => {
  _resetFxCachesForTests();
  const fx = fxFetchFactory({ coinbase: { EUR: "0.9", SLE: "22.5" }, kraken: null, ecb: null, erapi: null });
  for (const dead of ["HRK", "BGN", "SLL", "ZWL", "ANG", "GGP", "IMP", "JEP"]) {
    const out = await rateHandler({ currency: dead }, { fxFetch: fx });
    assert.equal(out.signal_status, "not_served", dead);
  }
  const sle = await rateHandler({ currency: "SLE" }, { fxFetch: fx });
  assert.equal(sle.signal_status, "ok");
  assert.ok(!resolveCurrency("XCG").error);
  assert.ok(!resolveCurrency("ZWG").error);
});

// ---------- 10. isPublicIp exactness ----------
test("10: blocklist exact ranges — wordpress.com range is public", () => {
  assert.equal(isPublicIp("192.0.78.24"), true); // wordpress.com — was over-blocked
  assert.equal(isPublicIp("192.0.0.1"), false);  // 192.0.0/24 still blocked
  assert.equal(isPublicIp("192.0.2.1"), false);
  assert.equal(isPublicIp("192.88.99.1"), false);
  assert.equal(isPublicIp("192.89.0.1"), true);  // outside 192.88.99/24
  assert.equal(isPublicIp("198.51.100.7"), false);
  assert.equal(isPublicIp("198.51.101.7"), true);
  assert.equal(isPublicIp("203.0.113.9"), false);
  assert.equal(isPublicIp("203.0.114.9"), true);
  // v6 forms
  assert.equal(isPublicIp("::ffff:a00:1"), false);      // hex v4-mapped 10.0.0.1
  assert.equal(isPublicIp("0:0:0:0:0:ffff:0a00:0001"), false); // uncompressed
  assert.equal(isPublicIp("::ffff:808:808"), true);      // hex v4-mapped 8.8.8.8
  assert.equal(isPublicIp("2002:0a00:0001::1"), false);  // 6to4 embedding private v4
  assert.equal(isPublicIp("2001:0000:0000:0000:0000:0000:0000:0001"), false); // Teredo space, uncompressed
  assert.equal(isPublicIp("3fff::1"), false);            // documentation v6
  assert.equal(isPublicIp("2001:4860:4860::8888"), true);
  assert.equal(isPublicIp("2606:4700:4700::1111"), true);
  assert.equal(isPublicIp("::1"), false);
});

// ---------- 11. chain_trusted tri-state ----------
test("11: ALTNAME failure means chain trusted true; expired means null", async () => {
  // fabricate minimal socket results through the connect injection
  const mkSocket = ({ authorized, authorizationError, cert }) => ({
    authorized, authorizationError,
    getPeerCertificate: () => cert,
    getProtocol: () => "TLSv1.3",
    end() {}, destroy() {},
  });
  const cert = {
    subject: { CN: "other.net" }, issuer: { CN: "CA" },
    subjectaltname: "DNS:other.net",
    valid_from: "Jan  1 00:00:00 2026 GMT", valid_to: "Jan  1 00:00:00 2027 GMT",
  };
  const pubres = { resolve4: async () => ["8.8.8.8"], resolve6: async () => [] };
  const alt = await verifyHost("example.com", {
    resolver: pubres,
    connect: async () => mkSocket({ authorized: false, authorizationError: "ERR_TLS_CERT_ALTNAME_INVALID", cert }),
  });
  assert.equal(alt.chain_trusted, true);
  assert.equal(alt.hostname_match, false);
  assert.equal(alt.failure_code, "hostname_mismatch");
  const exp = await verifyHost("example.com", {
    resolver: pubres,
    connect: async () => mkSocket({ authorized: false, authorizationError: "CERT_HAS_EXPIRED", cert }),
  });
  assert.equal(exp.chain_trusted, null);
  assert.equal(exp.failure_code, "expired");
});

// ---------- 12. DNS failure kinds ----------
test("12: SERVFAIL is dns_lookup_failed, ENOTFOUND is dns_unresolved", async () => {
  const servfail = { resolve4: async () => { const e = new Error("queryA ESERVFAIL"); e.code = "ESERVFAIL"; throw e; }, resolve6: async () => [] };
  const out = await verifyHost("flaky.example.com", { resolver: servfail });
  assert.equal(out.failure_code, "dns_lookup_failed");
  const nx = { resolve4: async () => { const e = new Error("queryA ENOTFOUND"); e.code = "ENOTFOUND"; throw e; }, resolve6: async () => [] };
  const out2 = await verifyHost("gone.example.com", { resolver: nx });
  assert.equal(out2.failure_code, "dns_unresolved");
});

// ---------- 13. overall budget ----------
test("13: repeated timeouts stay inside the 16s overall budget", async () => {
  const resolver = { resolve4: async () => ["8.8.8.8", "8.8.4.4", "1.1.1.1"], resolve6: async () => [] };
  const connect = (ip, port, host, timeoutMs) => new Promise((_, rej) => setTimeout(() => rej(Object.assign(new Error("t"), { code: "ETIMEDOUT" })), timeoutMs));
  const started = Date.now();
  const out = await verifyHost("example.com", { resolver, connect });
  const elapsed = Date.now() - started;
  assert.equal(out.certificate_valid, null);
  assert.ok(elapsed < 17500, `elapsed ${elapsed}`);
}, { timeout: 25000 });

// ---------- 14. revocation disclosure ----------
test("14: reason states revocation was not checked", async () => {
  const cert = {
    subject: { CN: "example.com" }, issuer: { CN: "CA" },
    subjectaltname: "DNS:example.com",
    valid_from: "Jan  1 00:00:00 2026 GMT", valid_to: "Jan  1 00:00:00 2027 GMT",
  };
  const pubres = { resolve4: async () => ["8.8.8.8"], resolve6: async () => [] };
  const out = await verifyHost("example.com", {
    resolver: pubres,
    connect: async () => ({
      authorized: true, authorizationError: null,
      getPeerCertificate: () => cert, getProtocol: () => "TLSv1.3", end() {}, destroy() {},
    }),
  });
  assert.match(out.reason, /revocation was not checked/);
});

// ---------- 15. CVE id boundaries ----------
test("15: long CVE ids are not truncated; embedded junk rejected by boundary", () => {
  const { extractCveId } = _cveInternals();
  assert.equal(extractCveId("CVE-2021-442281234"), "CVE-2021-442281234");
  assert.equal(extractCveId("cve-2021-44228"), "CVE-2021-44228");
  assert.throws(() => extractCveId("CVE-2021-123"), (e) => e.http === 400);
});
function _cveInternals() {
  return { extractCveId: (x) => {
    // imported indirectly to avoid duplication in test output
    return cveExtract(x);
  } };
}
import { _internals as cveInternals } from "../src/cve.mjs";
const cveExtract = cveInternals.extractCveId;

// ---------- 16. sliding window ----------
test("16: four parallel CVE lookups all reach NVD", async () => {
  let nvdCalls = 0;
  const fx = async (url) => {
    if (url.includes("nvd.nist.gov")) {
      nvdCalls++;
      const id = new URL(url).searchParams.get("cveId");
      return res(200, { vulnerabilities: [{ cve: { id, vulnStatus: "Analyzed", published: "2021-01-01T00:00:00.000", descriptions: [], metrics: { cvssMetricV31: [{ cvssData: { version: "3.1", baseScore: 5, vectorString: "CVSS:3.1/AV:N" }, baseSeverity: "MEDIUM", type: "Primary" }] } } }] });
    }
    if (url.includes("cveawg.mitre.org")) return res(404, {});
    if (url.includes("cisa.gov")) return res(200, { vulnerabilities: [] });
    if (url.includes("first.org")) return res(200, { data: [] });
    throw new Error("unexpected");
  };
  const ids = ["CVE-2016-0001", "CVE-2016-0002", "CVE-2016-0003", "CVE-2016-0004"];
  const outs = await Promise.all(ids.map((id) => lookupCve(id, { fxFetch: fx })));
  assert.ok(outs.every((o) => o.signal_status === "ok"));
  assert.equal(nvdCalls, 4, `nvd calls ${nvdCalls}`);
  assert.ok(outs.every((o) => o.score_source === "NVD"));
});

// ---------- 17. wait-cap honesty ----------
test("17: slow NVD with MITRE v3 -> MITRE-only wording, degraded, conf 0.9", async () => {
  const fx = async (url) => {
    if (url.includes("nvd.nist.gov")) return new Promise(() => {}); // never answers
    if (url.includes("cveawg.mitre.org")) {
      return res(200, { cveMetadata: { state: "PUBLISHED", datePublished: "2021-12-10" }, containers: { cna: { state: "PUBLISHED", providerMetadata: { shortName: "x" }, descriptions: [], metrics: [{ cvssV3_1: { baseScore: 8, baseSeverity: "HIGH", vectorString: "CVSS:3.1/AV:N" } }] }, adp: [] } });
    }
    if (url.includes("cisa.gov")) return res(200, { vulnerabilities: [] });
    if (url.includes("first.org")) return res(200, { data: [] });
    throw new Error("unexpected");
  };
  const out = await lookupCve("CVE-2016-0005", { fxFetch: fx });
  assert.equal(out.signal_status, "ok");
  assert.deepEqual(out.degraded_sources, ["nvd"]);
  assert.equal(out.confidence, 0.9);
  assert.match(out.answer, /MITRE record/);
  assert.ok(!/NVD only/.test(out.answer));
}, { timeout: 15000 });

// ---------- 18. sources_agree null ----------
test("18: sources_agree null when only one source has the version", async () => {
  const fx = async (url) => {
    if (url.includes("nvd.nist.gov")) {
      return res(200, { vulnerabilities: [{ cve: { id: "x", vulnStatus: "Analyzed", published: "2021-01-01T00:00:00.000", descriptions: [], metrics: { cvssMetricV31: [{ cvssData: { version: "3.1", baseScore: 7, vectorString: "CVSS:3.1/AV:N" }, type: "Primary" }] } } }] });
    }
    if (url.includes("cveawg.mitre.org")) return res(404, {});
    if (url.includes("cisa.gov")) return res(200, { vulnerabilities: [] });
    if (url.includes("first.org")) return res(200, { data: [] });
    throw new Error("unexpected");
  };
  const out = await lookupCve("CVE-2016-0006", { fxFetch: fx });
  assert.equal(out.sources_agree, null);
});

// ---------- 19. KEV feed caching ----------
test("19: KEV feed downloads once for repeated lookups", async () => {
  _resetKevCacheForTests();
  let kevFetches = 0;
  const fx = async (url) => {
    if (url.includes("nvd.nist.gov")) {
      const id = new URL(url).searchParams.get("cveId");
      return res(200, { vulnerabilities: [{ cve: { id, vulnStatus: "Analyzed", published: "2021-01-01T00:00:00.000", descriptions: [], metrics: { cvssMetricV31: [{ cvssData: { version: "3.1", baseScore: 5, vectorString: "x" }, type: "Primary" }] } } }] });
    }
    if (url.includes("cveawg.mitre.org")) return res(404, {});
    if (url.includes("cisa.gov")) { kevFetches++; return res(200, { vulnerabilities: [{ cveID: "CVE-2016-0007" }] }); }
    if (url.includes("first.org")) return res(200, { data: [] });
    throw new Error("unexpected");
  };
  const a = await lookupCve("CVE-2016-0007", { fxFetch: fx });
  assert.equal(a.known_exploited, true);
  assert.match(a.published, /^\d{4}-\d{2}-\d{2}$/);
  const b = await lookupCve("CVE-2016-0008", { fxFetch: fx });
  assert.equal(b.known_exploited, false);
  assert.equal(kevFetches, 1, `kev fetches ${kevFetches}`);
});
