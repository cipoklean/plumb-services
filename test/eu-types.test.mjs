import test from "node:test";
import assert from "node:assert/strict";
import { loadEu, _setListForTests, _clearListsForTests, screenName } from "../src/sanctions.mjs";

const COLS = ["fileGenerationDate", "Entity_LogicalId", "Entity_EU_ReferenceNumber", "Entity_SubjectType", "Entity_SubjectType_ClassificationCode", "Entity_Regulation_Programme", "NameAlias_WholeName", "NameAlias_FirstName", "NameAlias_MiddleName", "NameAlias_LastName", "Entity_Remark", "NameAlias_LogicalId"];
const csv = [
  COLS.join(";"),
  "23/12/2026;1;EU.1;P;person;UKR;Maria Vladimirovna EXAMPLOVA;;;;;11",
  "23/12/2026;2;EU.2;E;enterprise;UKR;North Example Export Bank;;;;;12",
].join("\n");

test("EU persons are individuals, so first and last name match around a middle name", async () => {
  const entries = await loadEu(async () => new Response("\uFEFF" + csv));
  assert.deepEqual(entries.map((e) => e.type), ["individual", "entity"]);
  _clearListsForTests();
  _setListForTests("ofac_sdn", [{ id: "9", name: "UNRELATED PARTY", aliases: [], type: "entity", programs: [], wallets: [], imo: [] }]);
  _setListForTests("eu", entries);
  const person = screenName("Maria Examplova");
  assert.equal(person.matched, true);
  assert.equal(person.matches[0].list, "EU");
  assert.equal(screenName("Example Bank").matched, false);
  _clearListsForTests();
});
