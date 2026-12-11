// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Minice — https://minice.ai
//
// `publishers` in the signed index (games-index-v1.md §2.7): matched by NUMERIC
// owner id against the registry's reviewed records, with the registry's own
// grant rules (lib/publishers.mjs names them).

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";

import { loadPublisherRegistry, publishersFor } from "../lib/publishers.mjs";
import { candidate, makeCatalogue } from "./catalogue.mjs";
import { ROOT, tmpdir } from "./helpers.mjs";

const TEAM_ID = 114572819; // KnlCE
const TEAM_ORG_ID = 280318216; // MINICE-AI, covered by KnlCE's record
const FIRST_PARTY = { schema: "astra.registry.first-party/1", github_ids: { [TEAM_ID]: { login: "KnlCE" }, [TEAM_ORG_ID]: { login: "MINICE-AI" } } };

const knlce = (extra = {}) => ({
  schema: "astra.registry.publisher/1", owner: "KnlCE", covers: ["MINICE-AI"],
  owner_ids: { KnlCE: String(TEAM_ID), "MINICE-AI": String(TEAM_ORG_ID) },
  display_name: "KNICE", description_text: "Astra's co-founder", tier: "astra_team", verified_at: "2026-08-19", ...extra,
});
const verified = (extra = {}) => ({
  schema: "astra.registry.publisher/1", owner: "someone", owner_ids: { someone: "777000111" },
  display_name: "Someone", tier: "verified", verified_at: "2026-10-01", last_confirmed_at: "2026-11-01", ...extra,
});

/** a registry checkout: publishers/<owner>.json for each record, policy/first-party.json */
function registryDir(records, { firstParty = FIRST_PARTY } = {}) {
  const dir = tmpdir("agc-registry-");
  fs.mkdirSync(path.join(dir, "publishers"));
  fs.mkdirSync(path.join(dir, "policy"));
  for (const r of records) fs.writeFileSync(path.join(dir, "publishers", `${r.owner}.json`), JSON.stringify(r));
  if (firstParty) fs.writeFileSync(path.join(dir, "policy", "first-party.json"), JSON.stringify(firstParty));
  return path.join(dir, "publishers");
}

const entryOf = (account, id) => ({ publisher: { account, repo_id: 1, repo_owner_id: id } });
const run = (records, entries, opts) => publishersFor(entries, loadPublisherRegistry(registryDir(records, opts)));

test("a matching numeric id gets the record's row, with github_id required and the optional members carried", () => {
  const { publishers, warnings } = run([knlce(), verified()], [entryOf("KnlCE", TEAM_ID), entryOf("someone", 777000111)]);
  assert.deepEqual(publishers.KnlCE, { display_name: "KNICE", github_id: TEAM_ID, description: "Astra's co-founder", tier: "astra_team", verified_at: "2026-08-19" });
  assert.deepEqual(publishers.someone, { display_name: "Someone", github_id: 777000111, tier: "verified", verified_at: "2026-10-01", last_confirmed_at: "2026-11-01" });
  assert.deepEqual(warnings, []);
});

test("a login that matches a record but carries a different id gets nothing (the login was given up and re-registered)", () => {
  const { publishers, warnings } = run([knlce(), verified()], [entryOf("KnlCE", 55555), entryOf("someone", 12)]);
  assert.deepEqual(publishers, {});
  assert.deepEqual(warnings, []);
});

test("an id matches whatever login the entry names: a renamed account keeps its badge under its new key", () => {
  const { publishers } = run([verified()], [entryOf("someone-new-name", 777000111)]);
  assert.equal(publishers["someone-new-name"].github_id, 777000111);
  assert.ok(!("someone" in publishers));
});

test("covers: an organisation id of a record matches, and astra_team needs every login it speaks for to be first-party", () => {
  const { publishers } = run([knlce()], [entryOf("MINICE-AI", TEAM_ORG_ID)]);
  assert.equal(publishers["MINICE-AI"].tier, "astra_team");
  assert.equal(publishers["MINICE-AI"].github_id, TEAM_ORG_ID);
  // the org id is not in the policy: the whole record is not first-party, so no astra_team row for either id
  const partial = { ...FIRST_PARTY, github_ids: { [TEAM_ID]: { login: "KnlCE" } } };
  assert.deepEqual(run([knlce()], [entryOf("KnlCE", TEAM_ID), entryOf("MINICE-AI", TEAM_ORG_ID)], { firstParty: partial }).publishers, {});
});

test("astra_team is granted only to an id in policy/first-party.json: a record that merely claims the tier gets nothing", () => {
  const rogue = { ...verified(), owner: "rogue", owner_ids: { rogue: "424242" }, tier: "astra_team", display_name: "Rogue" };
  assert.deepEqual(run([rogue], [entryOf("rogue", 424242)]).publishers, {});
});

test("a record that maps a login to somebody else's first-party id gives no badge in any tier", () => {
  const borrower = verified({ owner_ids: { someone: String(TEAM_ID) } }); // someone's record, KnlCE's id
  assert.deepEqual(run([borrower], [entryOf("someone", TEAM_ID)]).publishers, {});
});

test("two records claiming one id give neither a row, and a warning says so", () => {
  const a = verified({ owner: "alpha", owner_ids: { alpha: "900" }, display_name: "Alpha" });
  const b = verified({ owner: "beta", owner_ids: { beta: "900" }, display_name: "Beta" });
  const { publishers, warnings } = run([a, b], [entryOf("alpha", 900)]);
  assert.deepEqual(publishers, {});
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /900.*alpha\.json.*beta\.json/);
});

test("one login carried by entries with two owner ids gets no row (a row is keyed by login but means one account), and a warning", () => {
  const { publishers, warnings } = run([verified()], [entryOf("someone", 777000111), entryOf("someone", 888)]);
  assert.deepEqual(publishers, {});
  assert.match(warnings[0], /2 different owner ids/);
});

test("the registry's loader refusals: a record not named for its owner, two records for a login, a bad tier, a non-id, unreadable JSON, a missing policy", () => {
  const bad = (records, opts) => assert.throws(() => loadPublisherRegistry(registryDir(records, opts)), /not usable/);
  const dir = registryDir([verified()]);
  fs.writeFileSync(path.join(dir, "other.json"), JSON.stringify(verified())); // owner `someone` in other.json
  assert.throws(() => loadPublisherRegistry(dir), /does not match the file name/);
  bad([verified({ tier: "gold" })]);
  bad([verified({ owner_ids: { someone: "0123" } })]);
  bad([verified(), knlce({ covers: ["someone"] })]); // covers takes a login another record owns
  bad([verified({ verified_at: "yesterday" })]);
  bad([verified()], { firstParty: null });
  const garbled = registryDir([verified()]);
  fs.writeFileSync(path.join(garbled, "x.json"), "{ not json");
  assert.throws(() => loadPublisherRegistry(garbled), /not readable JSON/);
  assert.throws(() => loadPublisherRegistry(path.join(garbled, "absent")), /cannot be read/);
});

test("the signed index carries publishers, validates under the vendored schema, and the run reports the warnings", () => {
  const c = makeCatalogue();
  const registry = loadPublisherRegistry(registryDir([knlce(), verified()]));
  const report = c.sign({
    candidates: [candidate({ account: "KnlCE", slug: "p1", owner_id: TEAM_ID }), candidate({ account: "someone", slug: "p2", owner_id: 777000111 }), candidate({ account: "nobody", slug: "p3", owner_id: 5 })],
    publisherRegistry: registry,
  });
  const idx = c.dist("games-index.json").signed;
  assert.deepEqual(Object.keys(idx.publishers).sort(), ["KnlCE", "someone"]);
  assert.equal(idx.publishers.KnlCE.github_id, TEAM_ID);
  assert.deepEqual(report.warnings.filter((w) => w.startsWith("publishers:")), []);
});

test("a run with a conflict still signs: the conflicting account gets no row and the report carries the warning", () => {
  const c = makeCatalogue();
  const registry = loadPublisherRegistry(registryDir([verified()]));
  const report = c.sign({
    candidates: [candidate({ account: "someone", slug: "q1", owner_id: 777000111 }), candidate({ account: "someone", slug: "q2", owner_id: 31337 })],
    publisherRegistry: registry,
  });
  assert.equal("publishers" in c.dist("games-index.json").signed, false);
  assert.ok(report.warnings.some((w) => /someone.*2 different owner ids/.test(w)), JSON.stringify(report.warnings));
});

test("without a registry the index has no publishers member", () => {
  const c = makeCatalogue();
  c.sign({ candidates: [candidate({ account: "KnlCE", slug: "n1", owner_id: TEAM_ID })] });
  assert.equal("publishers" in c.dist("games-index.json").signed, false);
});

test("bin/sign.mjs and bin/resign.mjs refuse a malformed --publishers before anything moves", () => {
  const data = tmpdir("agc-bin-data-");
  fs.mkdirSync(path.join(data, "dist"));
  fs.writeFileSync(path.join(data, "dist", "games-index.json"), "unchanged");
  const bad = registryDir([verified({ tier: "gold" })]);
  for (const [bin, extra] of [["sign.mjs", []], ["resign.mjs", []]]) {
    const r = spawnSync(process.execPath, [path.join(ROOT, "bin", bin), "--data", data, "--trust", path.join(data, "no-trust.json"), "--publishers", bad, ...extra], { encoding: "utf8" });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stderr, /publisher records are not usable.*tier/, r.stderr);
  }
  assert.equal(fs.readFileSync(path.join(data, "dist", "games-index.json"), "utf8"), "unchanged");
  assert.deepEqual(fs.readdirSync(data).sort(), ["dist"]);
});

test("the committed sign.yml and resign.yml check out publishers/ and policy/first-party.json and pass --publishers", () => {
  for (const f of ["sign.yml", "resign.yml"]) {
    const t = fs.readFileSync(path.join(ROOT, ".github", "workflows", f), "utf8");
    assert.match(t, /sparse-checkout: \|\n\s+registry\/v1\/trust\.json\n\s+\/publishers\/\n\s+\/policy\/first-party\.json\n/, f);
    assert.match(t, /node bin\/(re)?sign\.mjs [^\n]*--publishers registry\/publishers/, f);
  }
});
