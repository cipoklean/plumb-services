import test from "node:test";
import assert from "node:assert/strict";
import { screenName, _setListForTests, _clearListsForTests, refreshList } from "../src/sanctions.mjs";
import { normalizeName, jaroWinkler, matchNameAgainst, tokensOf, sortedTokenString, looksLikeAddress, extractWallets, parseOfacPrimaryRow, parseOfacAltRow, parseUnXml, csvStreamParser } from "../src/sanctions-core.mjs";

function seedAllLists({ sdnAge = 0 } = {}) {
  const at = new Date(Date.now() - sdnAge).toISOString();
  _setListForTests("ofac_sdn", [{
    id: "28103", name: "PUTIN, Vladimir Vladimirovich", aliases: ["PUTIN, Vladimir"],
    type: "individual", programs: ["RUSSIA-EO14024"], remarks: "", wallets: [], imo: [],
  }, {
    id: "1000", name: "ROSNEFT OIL COMPANY", aliases: ["OJSC ROSNEFT OIL COMPANY"],
    type: "entity", programs: ["RUSSIA-EO14024"], remarks: "", wallets: [], imo: [],
  }, {
    id: "2000", name: "BANK ROSSIYA", aliases: [],
    type: "entity", programs: ["UKRAINE-EO13661"], remarks: "", wallets: [], imo: [],
  }, {
    id: "3000", name: "LAZARUS GROUP", aliases: ["DIAMOND SARTORIUS"],
    type: "entity", programs: ["DPRK"],
    remarks: "Digital Currency Address - ETH 0x098B716B8Aaf21512996DC57EB0615e2383E2f96; something else",
    wallets: [{ symbol: "ETH", address: "0x098B716B8Aaf21512996DC57EB0615e2383E2f96" }], imo: [],
  }, {
    id: "4000", name: "EVER MAGNIFICENT", aliases: [],
    type: "vessel", programs: ["IRAN"], remarks: "Vessel Registration Identification IMO 9151275",
    wallets: [], imo: ["9151275"],
  }], at);
  _setListForTests("ofac_cons", [{
    id: "c-1", name: "MULLER, Hans", aliases: [], type: "individual", programs: [], remarks: "", wallets: [], imo: [],
  }]);
  _setListForTests("un", [{
    id: "QDi.001", name: "EXAMPLE UN ENTITY", aliases: [], type: "entity", programs: [], remarks: "", wallets: [], imo: [],
  }]);
  _setListForTests("eu", []);
  _setListForTests("uk", []);
}

test.beforeEach(() => _clearListsForTests());

test("sanctions: rule (a) exact — reordered PUTIN, Vladimir Vladimirovich vs Vladimir Putin", () => {
  seedAllLists();
  const out = screenName("Vladimir Putin");
  assert.equal(out.signal_status, "ok");
  assert.equal(out.matched, true);
  const top = out.matches[0];
  assert.equal(top.match_type, "exact"); // same token set
  assert.equal(top.score, 1.0);
  assert.equal(top.list, "OFAC SDN");
  assert.equal(top.entry_id, "28103");
  assert.match(out.answer, /^Yes: "Vladimir Putin" matches PUTIN, Vladimir Vladimirovich on the OFAC SDN list/);
  assert.match(out.reason, /screening hit, not proof/);
});

test("sanctions: exact full-name match including middle name", () => {
  seedAllLists();
  const out = screenName("Vladimir Vladimirovich Putin");
  assert.equal(out.matched, true);
  assert.equal(out.matches[0].match_type, "exact");
});

test("sanctions: rule (b) partial — subset of tokens", () => {
  seedAllLists();
  const out = screenName("Rosneft Oil"); // tokens rosneft oil ⊆ rosneft oil company (company dropped as suffix)
  assert.equal(out.matched, true);
  assert.ok(["exact", "partial_name"].includes(out.matches[0].match_type));
  assert.ok(out.matches[0].score >= 0.95);
});

test("sanctions: two-token common name does not hit a longer listing", () => {
  seedAllLists();
  _setListForTests("ofac_cons", [{
    id: "c-mg", name: "GARCIA DURAN, Maria Del Rosario", aliases: [],
    type: "individual", programs: [], remarks: "", wallets: [], imo: [],
  }]);
  const out = screenName("Maria Garcia");
  assert.equal(out.matched, false);
  assert.equal(out.matches.length, 0);
});

test("sanctions: short entity query does not hit a longer alias", () => {
  seedAllLists();
  _setListForTests("ofac_cons", [{
    id: "c-kp", name: "FOREIGN TRADE BANK OF THE DPRK",
    aliases: ["NORTH KOREA'S FOREIGN TRADE BANK"],
    type: "entity", programs: [], remarks: "", wallets: [], imo: [],
  }]);
  const out = screenName("North Korea");
  assert.equal(out.matched, false);
  assert.equal(out.matches.length, 0);
});

test("sanctions: one extra listing token still partial-matches", () => {
  seedAllLists();
  _setListForTests("ofac_cons", [{
    id: "c-hc", name: "CLINTON, Hillary Rodham", aliases: [],
    type: "individual", programs: [], remarks: "", wallets: [], imo: [],
  }]);
  const out = screenName("Hillary Clinton");
  assert.equal(out.matched, true);
  assert.equal(out.matches[0].match_type, "partial_name");
});

test("sanctions: rule (c) fuzzy — small typo on same token count", () => {
  seedAllLists();
  const out = screenName("Rosnefto Oil"); // one added char in a long token: JW 0.98, pairs >= 0.85
  assert.equal(out.matched, true);
  assert.equal(out.matches[0].match_type, "fuzzy");
  assert.ok(out.matches[0].score >= 0.94);
});

test("sanctions: near match lands in possible_matches with matched false", () => {
  seedAllLists();
  // close-but-not-enough: extra token keeps JW in the 0.85-0.94 review band
  // ("hans muller peter" vs "hans muller": JW ~0.93, token counts differ so
  // no strict fuzzy promotion, and "peter" defeats the partial rule)
  const out = screenName("Hans Peter Muller");
  assert.equal(out.matched, false);
  assert.ok(out.possible_matches.length >= 1, JSON.stringify(out.possible_matches));
  assert.match(out.answer, /near match/i);
  assert.ok(out.possible_matches[0].score >= 0.85 && out.possible_matches[0].score < 0.94, `band ${out.possible_matches[0].score}`);
});

test("sanctions: diacritics fold — Müller matches MULLER, Hans partial", () => {
  seedAllLists();
  assert.equal(normalizeName("Müller"), "muller");
  const out = screenName("Hans Müller");
  assert.equal(out.matched, true);
});

test("sanctions: single-token query matches only exact full names", () => {
  seedAllLists();
  const no = screenName("Rosneft"); // listed name has more tokens: no match under rule (a)
  assert.equal(no.matched, false);
  // but a single-token exact alias/name would match:
  _setListForTests("ofac_cons", [{ id: "x1", name: "CIMEX", aliases: [], type: "entity", programs: [], remarks: "", wallets: [], imo: [] }]);
  const yes = screenName("cimex");
  assert.equal(yes.matched, true);
  assert.equal(yes.matches[0].match_type, "exact");
});

test("sanctions: wallet exact match, case-insensitive for 0x", () => {
  seedAllLists();
  const out = screenName("0x098b716b8aaf21512996dc57eb0615e2383e2f96");
  assert.equal(out.matched, true);
  assert.equal(out.matches[0].match_type, "exact_address");
  assert.equal(out.matches[0].entry_id, "3000");
});

test("sanctions: wallet one character off does not match", () => {
  seedAllLists();
  const out = screenName("0x098B716B8Aaf21512996DC57EB0615e2383E2f97");
  assert.equal(out.matched, false);
  assert.equal(out.matches.length, 0);
});

test("sanctions: wallet parsing from OFAC remarks", () => {
  const w = extractWallets("Digital Currency Address - XBT 1a2b3c; and Digital Currency Address - ETH 0xAABB");
  assert.deepEqual(w, [{ symbol: "XBT", address: "1a2b3c" }, { symbol: "ETH", address: "0xAABB" }]);
  assert.ok(looksLikeAddress("0x098B716B8Aaf21512996DC57EB0615e2383E2f96"));
  assert.equal(looksLikeAddress("Vladimir Putin"), null);
});

test("sanctions: vessel by IMO number", () => {
  seedAllLists();
  const out = screenName("IMO 9151275");
  assert.equal(out.matched, true);
  assert.equal(out.matches[0].match_type, "exact_imo");
  const bare = screenName("9151275");
  assert.equal(bare.matched, true);
});

test("sanctions: clear name answer lists all checked lists", () => {
  seedAllLists();
  const out = screenName("Apple Inc.");
  assert.equal(out.matched, false);
  assert.match(out.answer, /^No: "Apple Inc\." does not match any entry on the /);
  assert.match(out.answer, /OFAC SDN/);
  assert.match(out.answer, /UN/);
  assert.ok(out.confidence >= 0.9);
});

test("sanctions: missing list is disclosed and clear confidence drops to 0.6", () => {
  seedAllLists();
  _clearListsForTests();
  // only SDN loaded
  _setListForTests("ofac_sdn", [{ id: "1", name: "X", aliases: [], type: "entity", programs: [], remarks: "", wallets: [], imo: [] }]);
  const out = screenName("Totally Innocent Person");
  assert.equal(out.matched, false);
  assert.equal(out.confidence, 0.6);
  assert.ok(out.lists_unavailable.length >= 3, JSON.stringify(out.lists_unavailable));
  assert.match(out.answer, /unavailable for this check/);
});

test("sanctions: missing SDN entirely -> 503", () => {
  _clearListsForTests();
  assert.throws(() => screenName("Anyone"), (e) => e.http === 503);
});

test("sanctions: stale SDN (>48h) -> 503", () => {
  seedAllLists({ sdnAge: 49 * 3600 * 1000 });
  assert.throws(() => screenName("Anyone"), (e) => e.http === 503 && /48 hours/.test(e.message));
});

test("sanctions: 20% drop guard keeps the previous list", async () => {
  seedAllLists();
  // fixture fetch: prim rows shrink to near-zero
  const tinyCsv = '36,"ONLY ONE",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- \r\n';
  const altCsv = "";
  const fx = async (url) => ({
    ok: true, status: 200,
    body: (async function* () {})(),
    text: async () => (url.includes("ALT") ? altCsv : tinyCsv),
    json: async () => ({}),
  });
  // streamText expects a web stream reader; emulate minimal interface
  const fxStream = async (url) => {
    const text = url.includes("ALT") ? altCsv : tinyCsv;
    const bytes = new TextEncoder().encode(text);
    return {
      ok: true, status: 200,
      body: {
        getReader() {
          let sent = false;
          return { read: async () => (sent ? { done: true } : (sent = true, { done: false, value: bytes })) };
        },
      },
      text: async () => text,
    };
  };
  const r = await refreshList("ofac_sdn", { fxFetch: fxStream });
  assert.equal(r.kept_previous, true);
  assert.equal(r.count, 5); // the seeded count survives
});

test("sanctions: csv parser handles quoted commas and newlines", () => {
  const rows = [];
  const p = csvStreamParser(",", (r) => rows.push(r));
  p.push('1,"a,b",x\n2,"line1\nline2",y\n3,"q""q",z\n');
  p.flush();
  assert.deepEqual(rows[0], ["1", "a,b", "x"]);
  assert.deepEqual(rows[1], ["2", "line1\nline2", "y"]);
  assert.deepEqual(rows[2], ["3", 'q"q', "z"]);
});

test("sanctions: OFAC row parsing with -0- empties", () => {
  const r = parseOfacPrimaryRow(['36', 'AEROCARIBBEAN AIRLINES', '-0- ', 'CUBA', '-0- ', '-0- ', '-0- ', '-0- ', '-0- ', '-0- ', '-0- ', '-0- ']);
  assert.equal(r.name, "AEROCARIBBEAN AIRLINES");
  assert.deepEqual(r.programs, ["CUBA"]);
  assert.equal(r.remarks, "");
  const a = parseOfacAltRow(['36', '12', 'aka', 'AERO-CARIBBEAN', '-0- ']);
  assert.equal(a.entryId, "36");
  assert.equal(a.name, "AERO-CARIBBEAN");
});

test("sanctions: UN xml parsing extracts individuals, entities and aliases", () => {
  const xml = `<CONSOLIDATED_LIST><INDIVIDUALS><INDIVIDUAL>
    <REFERENCE_NUMBER>QDi.999</REFERENCE_NUMBER><UN_LIST_TYPE>Al-Qaida</UN_LIST_TYPE>
    <FIRST_NAME>AHMAD</FIRST_NAME><SECOND_NAME>TEST</SECOND_NAME>
    <INDIVIDUAL_ALIAS><QUALITY>Good</QUALITY><ALIAS_NAME>ABU TEST</ALIAS_NAME></INDIVIDUAL_ALIAS>
    <COMMENTS1>Remark here</COMMENTS1></INDIVIDUAL></INDIVIDUALS>
    <ENTITIES><ENTITY><REFERENCE_NUMBER>QDe.111</REFERENCE_NUMBER><NAME>TEST ENTITY</NAME>
    <ENTITY_ALIAS><ALIAS_NAME>TE ALIAS</ALIAS_NAME></ENTITY_ALIAS></ENTITY></ENTITIES></CONSOLIDATED_LIST>`;
  const entries = parseUnXml(xml);
  assert.equal(entries.length, 2);
  assert.equal(entries[0].name, "AHMAD TEST");
  assert.equal(entries[0].type, "individual");
  assert.deepEqual(entries[0].aliases, ["ABU TEST"]);
  assert.equal(entries[1].name, "TEST ENTITY");
  assert.deepEqual(entries[1].aliases, ["TE ALIAS"]);
});

test("sanctions: jaro-winkler sanity", () => {
  assert.ok(jaroWinkler("putin vladimir", "putin vladimir") === 1);
  assert.ok(jaroWinkler("muller hans", "muller hans") === 1);
  assert.ok(jaroWinkler("abcdef", "abcdeg") > 0.9);
  assert.ok(jaroWinkler("totally", "different") < 0.85);
});

test("sanctions: legal suffixes dropped for entities only", () => {
  assert.equal(normalizeName("ACME TRADING LLC", { entity: true }), "acme trading");
  assert.equal(normalizeName("ACME TRADING LLC", { entity: false }), "acme trading llc");
});

test("sanctions: empty name is a 400", () => {
  seedAllLists();
  assert.throws(() => screenName("  "), (e) => e.http === 400);
  assert.throws(() => screenName(null), (e) => e.http === 400);
});
