// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Minice — https://minice.ai
//
// `publishers` in the signed index (games-index-v1.md §2.7): matched by NUMERIC
// owner id against the registry's reviewed records, with the registry's own
// grant rules (lib/publishers.mjs names them).

import assert from "node:assert/strict";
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
  display_name: "KNICE", description_text: "Astra's co-founder", tier: "astra_team", verified_at: "2026-08-19",
  evidence: { kind: "first-party", note: "team" }, ...extra,
});
const verified = (extra = {}) => ({
  schema: "astra.registry.publisher/1", owner: "someone", owner_ids: { someone: "777000111" },
  display_name: "Someone", tier: "verified", verified_at: "2026-10-01", last_confirmed_at: "2026-11-01", expires_at: "2099-01-01",
  evidence: { kind: "domain", domain: "someone.example", proof: "https://someone.example/astra" }, ...extra,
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
const run = (records, entries, opts) => {
  const reg = loadPublisherRegistry(registryDir(records, opts));
  return { ...publishersFor(entries, reg, { today: "2026-12-11" }), problems: reg.problems };
};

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

test("login and id must agree: a record that names bob's id under another login does not badge bob", () => {
  const acme = verified({ owner: "acme", owner_ids: { acme: "4242" }, display_name: "Acme" });
  assert.deepEqual(run([acme], [entryOf("bob", 4242)]).publishers, {});
  assert.equal(Object.keys(run([acme], [entryOf("ACME", 4242)]).publishers).length, 1, "logins compare case-insensitively");
});

test("only owner and covers ids are read: an owner_ids key for any other login gives no row, and is reported", () => {
  const rec = verified({ owner: "mihailinl", owner_ids: { mihailinl: "193032699", evil: "666" } });
  const r = run([rec], [entryOf("evil", 666), entryOf("mihailinl", 193032699)]);
  assert.deepEqual(Object.keys(r.publishers), ["mihailinl"]);
  assert.ok(r.problems.some((p) => /evil/.test(p)), JSON.stringify(r.problems));
});

test("a record past its expires_at gives no row; one not yet past does", () => {
  assert.deepEqual(run([verified({ expires_at: "2026-12-10" })], [entryOf("someone", 777000111)]).publishers, {});
  assert.equal(Object.keys(run([verified({ expires_at: "2026-12-11" })], [entryOf("someone", 777000111)]).publishers).length, 1);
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

test("the loader never throws: a record without owner_ids or with a non-canonical id matches nothing; a malformed one is left out with a problem; the others still badge", () => {
  const { owner_ids, ...noIds } = verified({ owner: "noids", display_name: "NoIds" });
  const r = run([
    noIds,
    verified({ owner: "zeroid", owner_ids: { zeroid: "0123" }, display_name: "Zero" }),
    verified({ owner: "badtier", owner_ids: { badtier: "55" }, tier: "gold", display_name: "Bad" }),
    verified({ owner: "good", owner_ids: { good: "66" }, display_name: "Good" }),
  ], [entryOf("noids", 1), entryOf("zeroid", 123), entryOf("badtier", 55), entryOf("good", 66)]);
  assert.deepEqual(Object.keys(r.publishers), ["good"]);
  assert.equal(r.problems.length, 1);
  assert.match(r.problems[0], /badtier\.json.*publisher-v1/);
});

test("a record whose file name is not its owner, unreadable JSON, a symlink-free stray file and a login claimed twice are each left out, never thrown", () => {
  const dir = registryDir([verified()]);
  fs.writeFileSync(path.join(dir, "other.json"), JSON.stringify(verified({ owner_ids: { someone: "1" } })));
  fs.writeFileSync(path.join(dir, "x.json"), "{ not json");
  fs.writeFileSync(path.join(dir, "zclaimer.json"), JSON.stringify(verified({ owner: "zclaimer", covers: ["someone"], owner_ids: { zclaimer: "9", someone: "8" } })));
  const reg = loadPublisherRegistry(dir);
  assert.deepEqual(reg.records.map((r) => r.file), ["publishers/someone.json"]);
  assert.equal(reg.problems.length, 3, JSON.stringify(reg.problems));
});

test("a missing directory or policy gives no records and a problem, never a throw", () => {
  const absent = loadPublisherRegistry(path.join(tmpdir("agc-none-"), "publishers"));
  assert.deepEqual(absent.records, []);
  assert.match(absent.problems[0], /cannot be read/);
  const noPolicy = loadPublisherRegistry(registryDir([verified()], { firstParty: null }));
  assert.deepEqual(noPolicy.records, []);
  assert.match(noPolicy.problems[0], /first-party\.json is missing/);
  const broken = loadPublisherRegistry(registryDir([verified()], { firstParty: { schema: "nope" } }));
  assert.deepEqual(broken.records, []);
  assert.match(broken.problems[0], /not usable/);
});

test("the signed index carries publishers, validates under the vendored schema, and a clean run has no publisher problems", () => {
  const c = makeCatalogue();
  const registry = loadPublisherRegistry(registryDir([knlce(), verified()]));
  const report = c.sign({
    candidates: [candidate({ account: "KnlCE", slug: "p1", owner_id: TEAM_ID }), candidate({ account: "someone", slug: "p2", owner_id: 777000111 }), candidate({ account: "nobody", slug: "p3", owner_id: 5 })],
    publisherRegistry: registry,
  });
  const idx = c.dist("games-index.json").signed;
  assert.deepEqual(Object.keys(idx.publishers).sort(), ["KnlCE", "someone"]);
  assert.equal(idx.publishers.KnlCE.github_id, TEAM_ID);
  assert.deepEqual(report.publisherProblems, []);
});

test("a conflict is reported once and the run still signs without that account's row", () => {
  const c = makeCatalogue();
  const registry = loadPublisherRegistry(registryDir([verified()]));
  const report = c.sign({
    candidates: [candidate({ account: "someone", slug: "q1", owner_id: 777000111 }), candidate({ account: "someone", slug: "q2", owner_id: 31337 })],
    publisherRegistry: registry,
  });
  assert.equal("publishers" in c.dist("games-index.json").signed, false);
  assert.equal(report.publisherProblems.filter((w) => /someone.*2 different owner ids/.test(w)).length, 1, JSON.stringify(report.publisherProblems));
});

test("an entry whose publisher id and source owner id disagree leaves its account out, with a warning, and the run signs", () => {
  const c = makeCatalogue();
  const bad = candidate({ account: "someone", slug: "m1", owner_id: 777000111 });
  bad.entry.source.repo_owner_id = 999;
  const report = c.sign({ candidates: [bad], publisherRegistry: loadPublisherRegistry(registryDir([verified()])) });
  assert.equal("publishers" in c.dist("games-index.json").signed, false);
  assert.ok(report.publisherProblems.some((w) => /m1.*someone gets no publisher row/.test(w)), JSON.stringify(report.publisherProblems));
});

test("registry trouble never stops a sign: with no directory, no policy or a broken record the run signs, dist moves, and the problems are in the report", () => {
  for (const make of [
    () => loadPublisherRegistry(path.join(tmpdir("agc-none-"), "publishers")),
    () => loadPublisherRegistry(registryDir([verified()], { firstParty: null })),
    () => loadPublisherRegistry(registryDir([verified({ tier: "gold" })])),
  ]) {
    const c = makeCatalogue();
    const reg = make();
    const report = c.sign({ candidates: [candidate({ account: "someone", slug: "r1", owner_id: 777000111 })], publisherRegistry: reg });
    const idx = c.dist("games-index.json").signed;
    assert.equal(idx.entries.length, 1, "dist moved");
    assert.equal("publishers" in idx, false);
    assert.ok(report.publisherProblems.length >= 1);
  }
});

test("without a registry the index has no publishers member and no problems", () => {
  const c = makeCatalogue();
  const report = c.sign({ candidates: [candidate({ account: "KnlCE", slug: "n1", owner_id: TEAM_ID })] });
  assert.equal("publishers" in c.dist("games-index.json").signed, false);
  assert.deepEqual(report.publisherProblems, []);
});

test("bin/sign.mjs and bin/resign.mjs print publisher problems as ::error:: annotations and do not refuse on them", () => {
  const src = (f) => fs.readFileSync(path.join(ROOT, "bin", f), "utf8");
  for (const f of ["sign.mjs", "resign.mjs"]) {
    assert.match(src(f), /report\.publisherProblems[^\n]*::error::/, f);
    assert.match(src(f), /loadPublisherRegistry\(opt\("--publishers"\)\)/, f);
  }
});

test("the committed sign.yml and resign.yml check out publishers/ and policy/first-party.json and pass --publishers", () => {
  for (const f of ["sign.yml", "resign.yml"]) {
    const t = fs.readFileSync(path.join(ROOT, ".github", "workflows", f), "utf8");
    assert.match(t, /sparse-checkout: \|\n\s+registry\/v1\/trust\.json\n\s+\/publishers\/\n\s+\/policy\/first-party\.json\n/, f);
    assert.match(t, /node bin\/(re)?sign\.mjs [^\n]*--publishers registry\/publishers/, f);
  }
});

test("a record the validator itself cannot read (nested past its recursion limit) gives no records and a problem, never a throw", () => {
  const dir = registryDir([knlce()]);
  // parses in Node, but too deep for the validator process to parse
  fs.writeFileSync(path.join(dir, "deep.json"), `{"owner":"deep","x":${"[".repeat(200000)}${"]".repeat(200000)}}`);
  const reg = loadPublisherRegistry(dir);
  assert.deepEqual(reg.records, []);
  assert.match(reg.problems[0], /could not be validated/);
});
