import test from "node:test";
import assert from "node:assert/strict";
import { lookupCve, _internals, _resetKevCacheForTests } from "../src/cve.mjs";

const { extractCveId, pickScore } = _internals;

function res(status, body) {
  return { ok: status >= 200 && status < 300, status, json: async () => body, text: async () => JSON.stringify(body) };
}

function nvdJson(metrics, { status = "Analyzed", published = "2021-12-10T10:09:00.000", desc = "A test vulnerability." } = {}) {
  return {
    vulnerabilities: [{
      cve: {
        id: "CVE-TEST",
        vulnStatus: status,
        published,
        descriptions: [{ lang: "en", value: desc }],
        metrics,
      },
    }],
  };
}
function cvss31(score, vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", type = "Primary") {
  return { cvssData: { version: "3.1", baseScore: score, vectorString: vector }, baseSeverity: "CRITICAL", type, source: "nvd@nist.gov" };
}
function mitreJson({ cnaMetrics = [], adpMetrics = [], state = "PUBLISHED", desc = "A test vulnerability.", published = "2021-12-10" } = {}) {
  return {
    cveMetadata: { state, datePublished: published },
    containers: {
      cna: { state, providerMetadata: { shortName: "apache" }, descriptions: [{ lang: "en", value: desc }], metrics: cnaMetrics },
      adp: adpMetrics.map((m) => ({ providerMetadata: { shortName: "CISA-ADP" }, metrics: [m] })),
    },
  };
}
function mitreV31(score) {
  return { cvssV3_1: { baseScore: score, baseSeverity: score >= 9 ? "CRITICAL" : "HIGH", vectorString: "CVSS:3.1/AV:N" } };
}

// fixture router: per-test control of each upstream
function fxCve({ nvd = null, nvdDown = false, mitre = null, mitreDown = false } = {}) {
  return async (url) => {
    if (url.includes("nvd.nist.gov")) {
      if (nvdDown) throw new Error("nvd down");
      return res(200, nvd);
    }
    if (url.includes("cveawg.mitre.org")) {
      if (mitreDown) throw new Error("mitre down");
      if (mitre === "404") return res(404, {});
      return res(200, mitre);
    }
    if (url.includes("cisa.gov")) return res(200, { vulnerabilities: [] });
    if (url.includes("first.org")) return res(200, { data: [] });
    throw new Error(`unexpected ${url}`);
  };
}

test("cve: id extraction from free text", () => {
  assert.equal(extractCveId("cvss of cve-2021-44228?"), "CVE-2021-44228");
  assert.equal(extractCveId("CVE-2024-3094"), "CVE-2024-3094");
  assert.throws(() => extractCveId("no id here"), (e) => e.http === 400);
  assert.throws(() => extractCveId(""), (e) => e.http === 400);
});

test("cve: NVD Primary v3.1 wins over everything", async () => {
  const fx = fxCve({
    nvd: nvdJson({ cvssMetricV31: [cvss31(10)], cvssMetricV2: [{ cvssData: { version: "2.0", baseScore: 9.3, vectorString: "AV:N" }, type: "Primary" }] }),
    mitre: mitreJson({ cnaMetrics: [mitreV31(7.5)] }),
  });
  const out = await lookupCve("CVE-2021-44228", { fxFetch: fx });
  assert.equal(out.cvss_score, 10);
  assert.equal(out.cvss_version, "v3.1");
  assert.equal(out.score_source, "NVD");
  assert.equal(out.confidence, 0.8); // NVD 10 vs CNA 7.5 disagree -> capped
  assert.equal(out.sources_agree, false);
  assert.ok(out.other_scores.length >= 1);
  assert.match(out.answer, /CVE-2021-44228 has a CVSS v3.1 base score of 10/);
  assert.ok(out.notice.includes("not endorsed or certified by the NVD"));
});

test("cve: agreeing sources keep confidence 0.95 and sources_agree true", async () => {
  const fx = fxCve({
    nvd: nvdJson({ cvssMetricV31: [cvss31(10)] }),
    mitre: mitreJson({ cnaMetrics: [mitreV31(10)] }),
  });
  const out = await lookupCve("CVE-2021-44230", { fxFetch: fx });
  assert.equal(out.confidence, 0.95);
  assert.equal(out.sources_agree, true);
});

test("cve: CNA v3.1 used when NVD has no primary v3", async () => {
  const fx = fxCve({
    nvd: nvdJson({}),
    mitre: mitreJson({ cnaMetrics: [mitreV31(7.5)] }),
  });
  const out = await lookupCve("CVE-2024-3094", { fxFetch: fx });
  assert.equal(out.cvss_score, 7.5);
  assert.match(out.score_source, /MITRE/);
});

test("cve: selection order rank keys", () => {
  const entries = [
    { version: "4.0", score: 9, origin: "mitre", source: "x", type: "Primary" },
    { version: "3.1", score: 8, origin: "mitre", source: "CISA-ADP", type: "Primary" },
    { version: "3.1", score: 7, origin: "mitre", source: "apache", type: "Primary" },
    { version: "3.1", score: 6, origin: "nvd", source: "nvd@nist.gov", type: "Primary" },
  ];
  const { pick, hasV3 } = pickScore(entries);
  assert.equal(pick.score, 6); // NVD Primary v3.1 first
  assert.equal(hasV3, true);
  // without NVD primary: CNA beats CISA-ADP
  const noNvd = entries.filter((e) => e.origin !== "nvd");
  assert.equal(pickScore(noNvd).pick.score, 7);
  // v4 only when no v3 at all
  const v4only = pickScore([{ version: "4.0", score: 9, origin: "mitre", source: "x", type: "Primary" }, { version: "2.0", score: 5, origin: "nvd", type: "Primary" }]);
  assert.equal(v4only.pick.version, "4.0");
  assert.equal(v4only.hasV3, false);
});

test("cve: v2-only answer discloses no v3 score and confidence 0.7", async () => {
  const fx = fxCve({
    nvd: nvdJson({ cvssMetricV2: [{ cvssData: { version: "2.0", baseScore: 7.5, vectorString: "AV:N/AC:L" }, baseSeverity: "HIGH", type: "Primary" }] }),
    mitre: "404",
  });
  const out = await lookupCve("CVE-2014-0160", { fxFetch: fx });
  assert.equal(out.cvss_score, 7.5);
  assert.equal(out.cvss_version, "v2.0");
  assert.equal(out.confidence, 0.7);
  assert.match(out.answer, /no v3 score is published/i);
});

test("cve: rejected CVE declines with null", async () => {
  const fx = fxCve({
    nvd: nvdJson({}, { status: "Rejected" }),
    mitre: mitreJson({ state: "REJECTED", cnaMetrics: [] }),
  });
  const out = await lookupCve("CVE-2020-9999", { fxFetch: fx });
  assert.equal(out.signal_status, "not_served");
  assert.equal(out.cvss_score, null);
  assert.match(out.answer, /rejected/i);
});

test("cve: unknown CVE declines with null", async () => {
  const fx = fxCve({ nvd: { vulnerabilities: [] }, mitre: "404" });
  const out = await lookupCve("CVE-2099-00001", { fxFetch: fx });
  assert.equal(out.signal_status, "not_served");
  assert.equal(out.cvss_score, null);
});

test("cve: one source down answers from the other with disclosure and 0.85", async () => {
  const fx = fxCve({
    nvdDown: true,
    mitre: mitreJson({ cnaMetrics: [mitreV31(8.8)] }),
  });
  const out = await lookupCve("CVE-2017-0144", { fxFetch: fx });
  assert.equal(out.signal_status, "ok");
  assert.equal(out.cvss_score, 8.8);
  assert.equal(out.confidence, 0.85);
  assert.deepEqual(out.degraded_sources, ["nvd"]);
  assert.match(out.answer, /nvd was unavailable/i);
});

test("cve: both sources down -> 503", async () => {
  const fx = fxCve({ nvdDown: true, mitreDown: true });
  await assert.rejects(lookupCve("CVE-1999-0001", { fxFetch: fx }), (e) => e.http === 503);
});

test("cve: published but unscored declines", async () => {
  const fx = fxCve({ nvd: nvdJson({}), mitre: mitreJson({ cnaMetrics: [] }) });
  const out = await lookupCve("CVE-2022-11111", { fxFetch: fx });
  assert.equal(out.signal_status, "not_served");
  assert.equal(out.cvss_score, null);
  assert.match(out.answer, /no CVSS base score/i);
});

test("cve: KEV and EPSS enrichment is null-tolerant", async () => {
  _resetKevCacheForTests();
  const fx = async (url) => {
    if (url.includes("nvd.nist.gov")) return res(200, nvdJson({ cvssMetricV31: [cvss31(10)] }));
    if (url.includes("cveawg.mitre.org")) return res(200, mitreJson({}));
    if (url.includes("cisa.gov")) throw new Error("kev down");
    if (url.includes("first.org")) return res(500, {});
    throw new Error("unexpected");
  };
  const out = await lookupCve("CVE-2021-44229", { fxFetch: fx });
  assert.equal(out.known_exploited, null);
  assert.equal(out.epss, null);
  assert.equal(out.signal_status, "ok");
});
