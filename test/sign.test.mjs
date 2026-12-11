// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Minice — https://minice.ai
//
// Signing both documents (A§5.3; merged §2.2): the envelope verifies under
// the vendored registry verifier, the bodies validate against the S schemas
// through schemalite, serial = issued_at with the per-kind floor, and the
// signature's life under 8 days. Which keys may sign is test/trust.test.mjs.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { verifyEnvelope, publicKeyFromBase64 } from "../lib/vendor/astra-registry/bot/lib/sign.mjs";
import { bodyProblemsMany, declaredMembers, INDEX_SCHEMA, signatureCheck, successorProblems, verifyDocument, verifyEnvelopeAll, WITHDRAWN_SCHEMA, buildIndexBody, excludedRepoIds } from "../lib/documents.mjs";
import { LIFT_KEEP_SECONDS, LIFTS_MAX } from "../lib/model.mjs";
import { lastWithdrawn, listProblemsIntroduced, syncFirstPartyBindings, tryAct } from "../lib/pipeline.mjs";
import { actsUnaccounted } from "../lib/acts.mjs";
import { verifyingKeys } from "../lib/trust.mjs";
import { loadReserved, validateMany } from "../lib/schemas.mjs";
import { nextIssuedAt, selectSigner, selectSigners, signBoth } from "../lib/signing.mjs";
import { emptyModeration, loadPolicy, loadState, writeJson } from "../lib/state.mjs";
import { act, candidate, FOO_DESCRIPTOR, kindKeyRow, makeCatalogue, T0 } from "./catalogue.mjs";
import { throwawayKey } from "./helpers.mjs";

test("both documents are signed in one run, verify under the registry's verifier, and validate through schemalite", () => {
  const c = makeCatalogue();
  const r = c.sign({ candidates: [candidate(), candidate({ kind: "foundation", slug: "foo", engine: "foo-engine", descriptor: FOO_DESCRIPTOR })] });
  assert.deepEqual(r.accepted.map((a) => a.result), ["listed", "listed"]);
  const index = c.dist("games-index.json");
  const withdrawn = c.dist("games-withdrawn.json");
  const pub = [{ key_id: "astra-games-2026a", publicKey: publicKeyFromBase64(c.current.publicB64) }];
  assert.equal(verifyEnvelope(index, INDEX_SCHEMA, pub).ok, true);
  assert.equal(verifyEnvelope(withdrawn, WITHDRAWN_SCHEMA, pub).ok, true);
  assert.equal(verifyEnvelope(index, WITHDRAWN_SCHEMA, pub).ok, false, "the domain is the verifier's, so an index is not a withdrawn list");
  const [a, b] = validateMany([{ schema: "games-index-v1", doc: index.signed }, { schema: "games-withdrawn-v1", doc: withdrawn.signed }]);
  assert.ok(a.ok, a.error);
  assert.ok(b.ok, b.error);
  assert.equal(index.signed.serial, T0);
  assert.equal(index.signed.issued_at, T0);
  assert.equal(index.signed.expires_at, T0 + 7 * 86400);
  assert.equal(withdrawn.signed.issued_at, index.signed.issued_at, "one issued_at for both");
  assert.equal(index.signed.key_id, "games-current", "the body names the ROLE (the schema's enum)");
  assert.equal(index.signatures[0].key_id, "astra-games-2026a", "the signature names the kind key");
  assert.deepEqual(index.signed.engine_codes, { "foo-engine": { account: "author", repo_id: index.signed.entries.find((e) => e.kind === "foundation").publisher.repo_id, repo_owner_id: 800000001 } });
  assert.equal(index.signed.loaders[0].name, "doorstop-winhttp", "the loaders.json seed is served");
});

test("serial = issued_at, strictly above the kind's floor; a floor more than a day ahead refuses", () => {
  const c = makeCatalogue();
  c.sign();
  c.sign();
  assert.equal(c.dist("games-index.json").signed.serial, T0 + 1, "a second run in the same second still moves forward");
  assert.deepEqual(c.state("floors.json"), {
    kind: "games", index: T0 + 1, withdrawn: T0 + 1, spent: { [INDEX_SCHEMA]: [], [WITHDRAWN_SCHEMA]: [] },
    withdrawn_signers: [{ key_id: "astra-games-2026a", public_key: c.current.publicB64 }],
  });
  assert.equal(nextIssuedAt({ now: 100, floors: { index: 50, withdrawn: 99 } }), 100);
  assert.equal(nextIssuedAt({ now: 100, floors: { index: 150, withdrawn: 99 } }), 151);
  assert.throws(() => nextIssuedAt({ now: 100, floors: { index: 100 + 86400, withdrawn: 0 } }), /E_SERIAL_AHEAD/);
});

test("expiry: a signature lives 7 days, and nothing longer than 8 days is ever signed", () => {
  const c = makeCatalogue();
  c.sign();
  for (const f of ["games-index.json", "games-withdrawn.json"]) {
    const b = c.dist(f).signed;
    assert.equal(b.expires_at - b.issued_at, 7 * 86400);
    assert.ok(b.expires_at - b.issued_at <= 8 * 86400);
  }
  const signers = selectSigners({ env: c.env, floors: {}, kindKeys: c.kindKeys, now: T0 });
  const state = { entries: [], engineCodes: {}, moderation: emptyModeration(), withdrawn: { rows: [], held: [] }, health: {}, floors: {} };
  assert.throws(() => signBoth({ state, seedLoaders: { loaders: [] }, previous: null, signers, kindKeys: c.kindKeys, now: T0, expirySeconds: 8 * 86400 + 1 }), /E_EXPIRY_TOO_LONG/);
  const eight = signBoth({ state, seedLoaders: { loaders: [] }, previous: null, signers, kindKeys: c.kindKeys, now: T0, expirySeconds: 8 * 86400 });
  assert.equal(eight.index.signed.expires_at - eight.index.signed.issued_at, 8 * 86400, "exactly 8 days is within the cap");
});

test("the signer refuses to run with no key, and a refused run writes nothing", () => {
  const c = makeCatalogue();
  assert.throws(() => c.sign({ env: {} }), /E_KEY_ABSENT/);
  assert.throws(() => c.sign({ env: { GAMES_SIGNING_KEY_CURRENT: throwawayKey().seedB64 } }), /E_KEY_NOT_AUTHORISED/);
  assert.equal(fs.existsSync(path.join(c.data, "dist")), false);
});

test("B alone under N still signs games-next", () => {
  for (const slot of ["GAMES_SIGNING_KEY_NEXT", "GAMES_SIGNING_KEY_CURRENT"]) {
    const c = makeCatalogue();
    const r = c.sign({ env: { [slot]: c.next.seedB64 }, candidates: [candidate()] });
    for (const [f, domain] of [["games-index.json", INDEX_SCHEMA], ["games-withdrawn.json", WITHDRAWN_SCHEMA]]) {
      const d = c.dist(f);
      assert.deepEqual(d.signatures.map((x) => x.key_id), ["astra-games-2026b"], `${slot}: one signature`);
      assert.equal(d.signed.key_id, "games-next", `${slot}: today's routine rotation, unchanged`);
      assert.deepEqual(verifyDocument(d, { domain, kindKeys: c.kindKeys, now: T0, indexBody: c.dist("games-index.json").signed }), []);
    }
    assert.equal(r.keyId, "astra-games-2026b");
    assert.deepEqual(c.state("floors.json").spent[INDEX_SCHEMA], [{ key_id: "astra-games-2026a", public_key: c.current.publicB64 }]);
  }
});

test("the verifier collects every key, so the order of signatures does not matter", () => {
  const c = makeCatalogue({ withNext: true });
  c.sign({ candidates: [candidate()] });
  const idx = c.dist("games-index.json"); // signed B then A, body games-current
  const reversed = { ...idx, signatures: [...idx.signatures].reverse() };
  const trusted = verifyingKeys(c.kindKeys);
  for (const [order, e] of [["next first", idx], ["current first", reversed]]) {
    assert.deepEqual(verifyEnvelopeAll(e, INDEX_SCHEMA, trusted).verified.map((k) => k.key_id), ["astra-games-2026a", "astra-games-2026b"], order);
    assert.deepEqual(verifyDocument(e, { domain: INDEX_SCHEMA, kindKeys: c.kindKeys, now: T0 }), [], order);
  }
  // the vendored first-wins verifier sees one key, and which one is up to the order
  assert.equal(verifyEnvelope(idx, INDEX_SCHEMA, trusted).key_id, "astra-games-2026b");
  assert.equal(verifyEnvelope(reversed, INDEX_SCHEMA, trusted).key_id, "astra-games-2026a");
  // an entry naming a key id the verifier does not trust, or a malformed entry, is not counted and is no error
  const extra = { ...idx, signatures: [{ key_id: "astra-games-1999z", sig: c.dist("games-withdrawn.json").signatures[0].sig }, { key_id: "x", sig: "not base64!" }, { key_id: 7 }, ...idx.signatures] };
  assert.deepEqual(verifyDocument(extra, { domain: INDEX_SCHEMA, kindKeys: c.kindKeys, now: T0 }), []);
  // the claim must be among the verifying keys' roles in every order: drop A and the games-current body is refused
  for (const e of [idx, reversed]) {
    const bOnly = { ...e, signatures: e.signatures.filter((x) => x.key_id === "astra-games-2026b") };
    assert.ok(verifyDocument(bOnly, { domain: INDEX_SCHEMA, kindKeys: c.kindKeys, now: T0 }).some((p) => p.startsWith("the body names games-current")));
  }
  assert.equal(verifyEnvelopeAll(idx, WITHDRAWN_SCHEMA, trusted).ok, false, "the domain is still the verifier's");
});

test("the verifier counts a signature only in the client's spelling, and a key only from its not_before", () => {
  const c = makeCatalogue({ withNext: true });
  c.sign({ candidates: [candidate()] });
  const idx = c.dist("games-index.json"); // B then A, body games-current
  const trusted = verifyingKeys(c.kindKeys);
  const withA = (sig) => ({ ...idx, signatures: idx.signatures.map((x) => (x.key_id === "astra-games-2026a" ? { ...x, sig } : x)) });
  const a = idx.signatures.find((x) => x.key_id === "astra-games-2026a").sig;
  assert.match(a, /^[A-Za-z0-9+/]{86}==$/);
  // Node's base64 decoder reads all of these as A's 64 bytes; the client's strict decoder reads none of them
  for (const [why, sig] of [["unpadded", a.slice(0, -2)], ["a newline inside", `${a.slice(0, 40)}\n${a.slice(40)}`]]) {
    assert.equal(Buffer.from(sig, "base64").length, 64, `${why}: Node decodes it`);
    assert.deepEqual(verifyEnvelopeAll(withA(sig), INDEX_SCHEMA, trusted).verified.map((k) => k.key_id), ["astra-games-2026b"], why);
    assert.ok(verifyDocument(withA(sig), { domain: INDEX_SCHEMA, kindKeys: c.kindKeys, now: T0 }).some((p) => p.startsWith("the body names games-current")), why);
  }
  assert.deepEqual(verifyDocument(withA(` ${a}\n`), { domain: INDEX_SCHEMA, kindKeys: c.kindKeys, now: T0 }), [], "surrounding whitespace is trimmed, as the service trims it");

  // a key counts only once its not_before has come (the client's valid_at(judged_at))
  const by = (now) => signatureCheck(idx, INDEX_SCHEMA, c.kindKeys, now);
  assert.deepEqual(by(c.kindKeys.next.notBefore).verifiedBy.map((k) => k.key_id), ["astra-games-2026a", "astra-games-2026b"]);
  assert.deepEqual(by(c.kindKeys.next.notBefore - 1).verifiedBy.map((k) => k.key_id), ["astra-games-2026a"], "B is not yet a key a second before its not_before");
  assert.deepEqual(by(c.kindKeys.current.notBefore - 1).problems, ["signature: no games kind key of trust.json has reached its not_before"]);
  assert.throws(() => signatureCheck(idx, INDEX_SCHEMA, c.kindKeys), /needs now/);
});

test("the body's key_id enum in the pinned schema names roles, which is what the body carries", () => {
  const schema = JSON.parse(fs.readFileSync(new URL("../lib/vendor/astraplugins/spec/games/schemas/games-index-v1.schema.json", import.meta.url), "utf8"));
  assert.deepEqual([...schema.properties.key_id.enum].sort(), ["games-current", "games-next"]);
});

test("a tampered document fails verification", () => {
  const c = makeCatalogue();
  c.sign({ candidates: [candidate()] });
  const idx = c.dist("games-index.json");
  idx.signed.entries[0].source.sha256 = "0".repeat(64);
  assert.ok(verifyDocument(idx, { domain: INDEX_SCHEMA, kindKeys: c.kindKeys, now: T0 }).some((p) => p.startsWith("signature")));
});

test("first-party prereleases are stored, not listed", () => {
  const c = makeCatalogue();
  const r = c.sign({ candidates: [candidate({ account: "mihailinl", slug: "astra-peak", repo_id: 1409552680, owner_id: 193032699, status: "prerelease", first_party: true })] });
  assert.equal(r.accepted[0].result, "prerelease");
  assert.equal(c.dist("games-index.json").signed.entries.length, 0);
});

test("the signer re-checks engine-code ownership: the second of two racing claims is refused", () => {
  const c = makeCatalogue();
  const a = candidate({ kind: "foundation", slug: "foo-a", engine: "foo-engine", descriptor: FOO_DESCRIPTOR, account: "first" });
  const b = candidate({ kind: "foundation", slug: "foo-b", engine: "foo-engine", descriptor: FOO_DESCRIPTOR, account: "second" });
  const r = c.sign({ candidates: [a, b] });
  assert.deepEqual(r.accepted.map((x) => x.result), ["listed", "refused"]);
  assert.match(r.accepted[1].reason, /engine-code-taken/);
});

test("a held candidate (changed hands) is parked for a person, not listed", () => {
  const c = makeCatalogue();
  const h = candidate({ verdict: "hold", findings: [{ code: "R_IDENTITY_CHANGED", message: "moved" }] });
  const r = c.sign({ candidates: [h] });
  assert.equal(r.accepted[0].result, "held");
  assert.equal(c.dist("games-index.json").signed.entries.length, 0);
  assert.equal(c.state("holds.json").length, 1);
});

// ── merged §5.2 members wait for the schema ────────────────────────────────

test("§5.2: health, unmaintained and recommended_foundations are emitted only when the pinned schema declares them", () => {
  const members = declaredMembers();
  assert.deepEqual(members, { health: false, unmaintained: false, successor_entry_id: false, recommended_foundations: false }, "S has not declared them at d46e44a; when it does, re-pin and this flips");
  const c = makeCatalogue();
  c.sign({ candidates: [candidate({ slug: "h1" })], health: { "author/h1": { rating_avg: 437, rating_count: 12, open_reports_unanswered: 1, reports_sent: 25, reports_failed: 5 } } });
  const idx = c.dist("games-index.json").signed;
  assert.equal("health" in idx.entries[0], false);

  // with every member declared (what S will publish), they appear, integers only
  const state = {
    entries: [{ entry: idx.entries[0], meta: { status: "listed", released_at: T0 - 3600 } }],
    engineCodes: {}, moderation: { ...emptyModeration(), recommended_foundations: { "foo-engine": "author/h1" } }, withdrawn: { rows: [], held: [] },
    health: { "author/h1": { rating_avg: 437, rating_count: 12, open_reports_unanswered: 1, reports_sent: 25, reports_failed: 5 } },
  };
  const body = buildIndexBody({ state, seedLoaders: { loaders: [] }, issuedAt: T0, keyId: "games-current", members: { health: true, unmaintained: true, successor_entry_id: true, recommended_foundations: true } });
  assert.deepEqual(body.entries[0].health, { last_release_at: T0 - 3600, rating_avg: 437, rating_count: 12, open_reports_unanswered: 1, failure_rate: 2000 });
  assert.deepEqual(body.recommended_foundations, { "foo-engine": "author/h1" });
  state.health["author/h1"].reports_sent = 19;
  const fewer = buildIndexBody({ state, seedLoaders: { loaders: [] }, issuedAt: T0, keyId: "games-current", members: { health: true } });
  assert.equal("failure_rate" in fewer.entries[0].health, false, "fewer than 20 reports means no value");
});

test("description: the index carries each entry's description, {} for an entry that has none, and the signed index validates", () => {
  const c = makeCatalogue();
  const withText = candidate({ slug: "d1" });
  withText.entry.description = { en: "Climb together.", ru: "Лазайте вместе." };
  const without = candidate({ slug: "d2" });
  delete without.entry.description; // an entry listed before the member existed
  c.sign({ candidates: [withText, without] });
  const idx = c.dist("games-index.json").signed;
  assert.deepEqual(idx.entries.find((e) => e.id.endsWith("/d1")).description, { en: "Climb together.", ru: "Лазайте вместе." });
  assert.deepEqual(idx.entries.find((e) => e.id.endsWith("/d2")).description, {});
});

// ── K12: AstraPlugins' index and withdrawn goldens through this validator ──

test("K12: every index and withdrawn golden gets the verdict vectors.json records", () => {
  const AP = new URL("../lib/vendor/astraplugins/testdata/games/", import.meta.url);
  const vectors = JSON.parse(fs.readFileSync(new URL("vectors.json", AP), "utf8"));
  const load = (rel) => JSON.parse(fs.readFileSync(new URL(rel, AP), "utf8"));
  const referenceNow = load(vectors.index.valid[0].file).issued_at;
  const cases = [];
  for (const [domain, group] of [[INDEX_SCHEMA, vectors.index], [WITHDRAWN_SCHEMA, vectors.withdrawn]]) {
    for (const v of [...group.valid, ...group.invalid]) cases.push({ v, domain, body: load(v.file) });
  }
  const results = bodyProblemsMany(cases, { now: referenceNow });
  cases.forEach(({ v }, i) => {
    const problems = results[i];
    assert.equal(problems.length === 0, v.verdict === "accept", `${v.file}: ${problems.join("; ") || "no problems"}`);
    if (v.check === "semantic") assert.ok(problems.some((p) => p.startsWith(v.rule)), `${v.file}: ${v.rule} not among ${problems}`);
  });
});

test("bin/keygen.mjs writes a 0600 seed, refuses to overwrite, and prints only the kind_keys row", async () => {
  const { execFileSync } = await import("node:child_process");
  const { tmpdir } = await import("./helpers.mjs");
  const out = path.join(tmpdir(), "astra-games-2026a.ed25519"); // a throwaway path, never the real key directory
  const keygen = new URL("../bin/keygen.mjs", import.meta.url).pathname;
  const argv = ["--role", "current", "--key-id", "astra-games-2026a", "--not-before", "2026-10-01T00:00:00Z", "--out", out];
  const printed = execFileSync(process.execPath, [keygen, ...argv], { encoding: "utf8" });
  const row = JSON.parse(printed);
  assert.deepEqual(Object.keys(row).sort(), ["alg", "key_id", "kind", "not_before", "public_key", "role"]);
  assert.equal(row.kind, "games");
  assert.equal(row.alg, "ed25519");
  assert.equal(Buffer.from(row.public_key, "base64").length, 32);
  assert.equal(fs.statSync(out).mode & 0o777, 0o600);
  const seed = fs.readFileSync(out, "utf8").trim();
  assert.ok(!printed.includes(seed), "the seed is never printed");
  const other = throwawayKey();
  const kindKeys = { current: { ...row, notBefore: Math.floor(Date.parse(row.not_before) / 1000) }, next: { ...row, role: "next", key_id: "astra-games-2026b", public_key: other.publicB64, notBefore: 0 } };
  const signer = selectSigner({ env: { GAMES_SIGNING_KEY_CURRENT: seed }, floors: {}, kindKeys, now: T0, schema: INDEX_SCHEMA });
  assert.equal(signer.public_key, row.public_key);
  assert.throws(() => execFileSync(process.execPath, [keygen, ...argv], { stdio: "pipe" }));
});

test("rights gate, sign side: a candidate whose findings hold a wait, or whose parts carry no content_confirmed, is never listed", () => {
  const c = makeCatalogue();
  const part = { path: "art/cover.png", kind: "art", title: "Cover", credit: "author", licence: "CC0-1.0", licence_source: "declared", sha256: "e".repeat(64) };
  const forged = candidate();
  forged.findings = [{ code: "W_CONTENT_UNCONFIRMED", message: "1 content part(s) wait" }]; // verdict still says accept
  const unconfirmed = candidate();
  unconfirmed.entry.content = [part];
  const confirmed = candidate();
  confirmed.entry.content = [part];
  confirmed.entry.content_confirmed = { "market.rights.art": 2 };
  const r = c.sign({ candidates: [forged, unconfirmed, confirmed] });
  assert.deepEqual(r.accepted.map((a) => a.result), ["refused", "refused", "listed"], JSON.stringify(r.accepted));
  assert.match(r.accepted[0].reason, /W_CONTENT_UNCONFIRMED/);
  assert.match(r.accepted[1].reason, /content_confirmed/);
  const listed = c.dist("games-index.json").signed.entries.find((e) => e.id === confirmed.entry.id);
  assert.deepEqual(listed.content_confirmed, { "market.rights.art": 2 });
});

test("an accepted candidate clears its own stale hold, and only its own", () => {
  const c = makeCatalogue();
  const fp = { account: "mihailinl", slug: "astra-peak", repo_id: 1409552680, owner_id: 193032699, first_party: true };
  const unpinned = candidate({ ...fp, verdict: "hold", findings: [{ code: "H_FIRST_PARTY_UNPINNED", message: "no pin" }] });
  const other = candidate({ verdict: "hold", findings: [{ code: "R_IDENTITY_CHANGED", message: "moved" }] });
  c.sign({ candidates: [unpinned, other] });
  assert.equal(c.state("holds.json").length, 2);
  // the owner added the pin; the same release is leased and ingested again
  const pinned = candidate({ ...fp });
  const r = c.sign({ candidates: [pinned] });
  assert.equal(r.accepted[0].result, "listed", JSON.stringify(r.accepted));
  assert.deepEqual(c.state("holds.json").map((h) => h.hold_id), [`${other.request.repo_id}@v1.0.0`], "the listed release's hold is gone; the other stays");
});

// ── a security revoke never leaves the list without its lift ──────────────
//
// A client keeps a security revoke it applied until a signed lift names it;
// a fresh install reads only the current list. So a correctly signed list
// from which such a row is merely gone releases it nowhere it was seen and
// offers the revoked versions to everybody new. The signer holds every list
// to the one it published last (documents.mjs successorProblems), read from
// dist/ (pipeline.mjs lastWithdrawn). Found on 2026-11-10 with the ops
// stand's `act lift --state-only`, which edits the state and signs no lift.

const DAY = 86400;
const REPO = 930000001;
const SUBJECT = { repo_id: REPO, versions: "<=1.0.0" };
const STICKY = { ...SUBJECT, act: "revoke", floor_effect: "no-play", reason_code: "security", reason_text: "A credential stealer.", at: T0 };
const revoke = (payload = {}, at = T0) => act("M_REVOKE", { ...SUBJECT, reason_code: "security", reason_text: "A credential stealer.", ...payload }, at);
const liftAct = (payload = {}, at = T0 + 60) => act("M_LIFT", { ...SUBJECT, lifts_at: T0, kinds: ["revoke"], reason_text: "The advisory named another package.", ...payload }, at);
const listOf = (c) => c.dist("games-withdrawn.json").signed;
const withdrawnFile = (c) => path.join(c.data, "withdrawn.json");
const distFile = (c) => path.join(c.data, "dist", "games-withdrawn.json");
/** Edit the state's withdrawn.json by hand, as nothing in the signer does. */
const editState = (c, edit) => {
  const w = c.state("withdrawn.json");
  fs.writeFileSync(withdrawnFile(c), JSON.stringify(edit(w) ?? w));
};
/** Every file of the data directory, to show a refused run wrote nothing. */
const snapshot = (c) => Object.fromEntries(fs.readdirSync(c.data, { recursive: true }).sort()
  .filter((f) => fs.statSync(path.join(c.data, f)).isFile()).map((f) => [f, fs.readFileSync(path.join(c.data, f), "utf8")]));
const refusedUnchanged = (c, run, pattern) => {
  const before = snapshot(c);
  assert.throws(run, pattern);
  assert.deepEqual(snapshot(c), before, "a refused run writes nothing");
};

/** A catalogue whose published list carries one security revoke. */
function revoked() {
  const c = makeCatalogue();
  c.sign({ candidates: [candidate({ repo_id: REPO, slug: "peak-gi" })] });
  assert.deepEqual(c.sign({ acts: [revoke()] }).refusedActs, []);
  assert.deepEqual(listOf(c).rows, [STICKY]);
  return c;
}

/**
 * A state that lost a security revoke, refused twice over: by acts/, the
 * record that still names the act (E_STATE_ACTS, before anything is applied),
 * and, with acts/ lost too, by the list published last (sticky-row-vanished).
 */
const LOST = "is neither in withdrawn\\.json \\(row or held, by its ref\\) nor ended by a recorded lift";
const refusedBoth = (c, run, pattern, why = LOST) => {
  refusedUnchanged(c, run, new RegExp(`^Error: E_STATE_ACTS: act-unaccounted: acts/000001\\.json \\(ref act-\\d+\\), a security revoke of repo ${REPO}  <=1\\.0\\.0, ${why}`));
  const acts = path.join(c.data, "acts");
  const kept = fs.mkdtempSync(path.join(path.dirname(c.data), "acts-"));
  fs.cpSync(acts, kept, { recursive: true });
  fs.rmSync(acts, { recursive: true });
  try {
    refusedUnchanged(c, run, pattern);
  } finally {
    fs.cpSync(kept, acts, { recursive: true });
  }
};

const VANISHED_ROW = new RegExp(`^Error: E_SELF_VERIFY: withdrawn: sticky-row-vanished: repo ${REPO}  <=1\\.0\\.0 at ${T0} is a security revoke in the list published before this one`);

test("a sticky row that stays is signed again, day after day, and so is one lifted by its act", () => {
  const c = revoked();
  c.sign({ now: T0 + DAY });
  c.sign({ now: T0 + 2 * DAY });
  assert.deepEqual(listOf(c).rows, [STICKY]);
  // lifted as the signer lifts: the row leaves and its lift is in the same list
  assert.deepEqual(c.sign({ now: T0 + 3 * DAY, acts: [liftAct({}, T0 + 3 * DAY)] }).refusedActs, []);
  assert.deepEqual(listOf(c).rows, []);
  assert.deepEqual(listOf(c).lifts, [{ ...SUBJECT, lifts_at: T0, at: T0 + 3 * DAY }]);
  c.sign({ now: T0 + 4 * DAY });
  assert.deepEqual(listOf(c).lifts.length, 1);
});

test("a sticky row dropped from the state with no lift refuses the run, naming the subject and its at, and nothing is written", () => {
  const c = revoked();
  const [row] = c.state("withdrawn.json").rows;
  editState(c, (w) => { w.rows = []; });
  refusedBoth(c, () => c.sign({ now: T0 + DAY }), VANISHED_ROW);
  // an act in the same run does not get it through, and is not blamed for it: the run stops, the act is served again
  refusedBoth(c, () => c.sign({ now: T0 + DAY, acts: [act("M_DEPRECATE", { repo_id: REPO, versions: "<2.0.0", reason_code: "broken" }, T0 + DAY)] }), VANISHED_ROW);
  // put back, it signs
  editState(c, (w) => { w.rows = [row]; });
  c.sign({ now: T0 + DAY });
  assert.deepEqual(listOf(c).rows, [STICKY]);
});

test("a sticky row whose at was changed, or that is no longer a security revoke, is not the row clients hold", () => {
  const c = revoked();
  editState(c, (w) => { w.rows[0].at = T0 + 5; });
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), VANISHED_ROW);
  const d = revoked();
  editState(d, (w) => { w.rows[0].reason_code = "policy"; });
  refusedBoth(d, () => d.sign({ now: T0 + DAY }), VANISHED_ROW);
  const e = revoked();
  editState(e, (w) => { Object.assign(w.rows[0], { act: "yank", floor_effect: "no-offer", reason_code: "broken" }); });
  refusedBoth(e, () => e.sign({ now: T0 + DAY }), VANISHED_ROW);
  // another version range is another subject
  const f = revoked();
  editState(f, (w) => { w.rows[0].versions = "<=1.0.1"; });
  refusedUnchanged(f, () => f.sign({ now: T0 + DAY }), VANISHED_ROW);
});

test("a row that is not sticky may vanish: clients release it by absence", () => {
  const c = makeCatalogue();
  c.sign({ candidates: [candidate({ repo_id: REPO, slug: "peak-gi" })] });
  c.sign({ acts: [act("M_YANK", { repo_id: REPO, versions: "*", reason_code: "broken" }), revoke({ versions: "<0.5.0", reason_code: "policy" }, T0 + 1)] });
  assert.deepEqual(listOf(c).rows.map((r) => [r.act, r.reason_code]), [["yank", "broken"], ["revoke", "policy"]]);
  editState(c, (w) => { w.rows = []; });
  c.sign({ now: T0 + DAY });
  assert.deepEqual(listOf(c).rows, []);
  assert.deepEqual(listOf(c).lifts, []);
});

test("a state file replaced by an older one refuses the run", () => {
  const c = makeCatalogue();
  c.sign({ candidates: [candidate({ repo_id: REPO, slug: "peak-gi" })] });
  const older = fs.readFileSync(withdrawnFile(c), "utf8");
  c.sign({ acts: [revoke()] });
  const withRow = fs.readFileSync(withdrawnFile(c), "utf8");
  fs.writeFileSync(withdrawnFile(c), older);
  refusedBoth(c, () => c.sign({ now: T0 + DAY }), VANISHED_ROW);
  // the file lost altogether reads as an empty state: the same refusal
  fs.rmSync(withdrawnFile(c));
  refusedBoth(c, () => c.sign({ now: T0 + DAY }), VANISHED_ROW);
  // and an older state from after the lift has lost the lift
  fs.writeFileSync(withdrawnFile(c), withRow);
  c.sign({ now: T0 + DAY, acts: [liftAct({}, T0 + DAY)] });
  fs.writeFileSync(withdrawnFile(c), older);
  refusedBoth(c, () => c.sign({ now: T0 + 2 * DAY }),
    new RegExp(`^Error: E_SELF_VERIFY: withdrawn: sticky-lift-vanished: repo ${REPO}  <=1\\.0\\.0 at ${T0} is lifted in the list published before this one .*; the state has no record of it`),
    "was lifted by acts/000002\\.json \\(ref act-\\d+, applied at \\d+\\), and withdrawn\\.json keeps no record of that lift as a security lift applied then");
  // with the row back and the lift gone, both the row is not contradicted and the lift is still owed
  fs.writeFileSync(withdrawnFile(c), withRow);
  refusedUnchanged(c, () => c.sign({ now: T0 + 2 * DAY }), /sticky-lift-vanished/);
});

const youngLifts = (n) => Array.from({ length: n }, (_, i) => ({ repo_id: 5, versions: `<0.0.${i}`, lifts_at: T0 - 9 * DAY, at: T0 - 8 * DAY + i, applied_at: T0 - 8 * DAY, by: "mod-1", reason_text: "x", lifted: ["revoke"], sticky: true }));

test("a sticky lift younger than 365 days never leaves the list; one a year old may make room, and so may a lift of a row that was not sticky", () => {
  const c = revoked();
  editState(c, (w) => { w.lifts = youngLifts(LIFTS_MAX); });
  c.sign();
  assert.equal(listOf(c).lifts.length, LIFTS_MAX);
  const gone = `repo 5  <0\\.0\\.0 at ${T0 - 9 * DAY}`;
  // taken out of the state
  const full = c.state("withdrawn.json");
  editState(c, (w) => { w.lifts.shift(); });
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), new RegExp(`sticky-lift-vanished: ${gone} .*; the state has no record of it, so it is read as a young lift of a security revoke`));
  // pushed off the end of the list by a record written beside it: the state knows it, and knows it is young
  editState(c, () => ({ ...full, lifts: [...full.lifts, { ...youngLifts(1)[0], versions: "<9.9.9", at: T0 }] }));
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), new RegExp(`sticky-lift-vanished: ${gone} .*; it lifted a security revoke and the signer applied it less than 365 days ago`));
  // a year after the signer applied it, retention drops it for the next security lift, and that list is signed
  editState(c, () => ({ ...full, lifts: full.lifts.map((l, i) => (i === 0 ? { ...l, applied_at: T0 - LIFT_KEEP_SECONDS } : l)) }));
  assert.deepEqual(c.sign({ acts: [liftAct()] }).refusedActs, []);
  assert.equal(listOf(c).lifts.length, LIFTS_MAX);
  assert.ok(!listOf(c).lifts.some((l) => l.versions === "<0.0.0"), "the lift applied a year ago made room");
  assert.ok(listOf(c).lifts.some((l) => l.repo_id === REPO), "for the new one");
  // a lift of a row that was not sticky makes room at any age
  c.sign({ acts: [revoke({ versions: "*" }, T0 + 1)] });
  editState(c, (w) => { w.lifts[5].sticky = false; });
  assert.deepEqual(c.sign({ acts: [liftAct({ versions: "*", lifts_at: T0 + 1 })] }).refusedActs, []);
  assert.equal(listOf(c).lifts.length, LIFTS_MAX);
});

test("the first run has no list to answer to, signs, and leaves the one the next run answers to", () => {
  const c = makeCatalogue();
  assert.equal(lastWithdrawn({ dataDir: c.data, state: loadState(c.data), kindKeys: c.kindKeys }), null);
  c.sign({ candidates: [candidate({ repo_id: REPO, slug: "peak-gi" })] });
  const first = lastWithdrawn({ dataDir: c.data, state: loadState(c.data), kindKeys: c.kindKeys });
  assert.deepEqual(first, { body: listOf(c), lifts: [] });
  c.sign({ acts: [revoke()] });
  c.sign({ acts: [liftAct()] });
  const third = lastWithdrawn({ dataDir: c.data, state: loadState(c.data), kindKeys: c.kindKeys });
  assert.deepEqual(third.body, listOf(c));
  assert.deepEqual(third.lifts, c.state("withdrawn.json").lifts, "with what the state records of its lifts");
  // a state seeded by hand before anything was signed is still a first run
  const d = makeCatalogue();
  writeJson(withdrawnFile(d), { rows: [{ ...STICKY, act_ref: "seed" }], held: [], lifts: [], spent: [] });
  writeJson(path.join(d.data, "floors.json"), { kind: "games", index: 0, withdrawn: 0 });
  d.sign();
  assert.deepEqual(listOf(d).rows, [STICKY]);
});

test("a previous list that is missing after a signing, unreadable, unsigned or not the last one refuses the run: it is never read as nothing to compare with", () => {
  const PREVIOUS = /^Error: E_STATE_PREVIOUS: dist\/games-withdrawn\.json /;
  const whole = (re) => new RegExp(`${PREVIOUS.source}${re}; refusing to sign a withdrawn list that cannot be compared with the last one published`);
  // missing, with each trace of a signing on its own
  const c = revoked();
  const kept = fs.readFileSync(distFile(c), "utf8");
  fs.rmSync(distFile(c));
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), whole(`is missing, and this is not a first run: floors\\.json records signed documents \\(index ${T0 + 1}, withdrawn ${T0 + 1}\\), dist/ holds a signed index, 1 applied act is recorded, entries\\.json lists 1 accepted release, withdrawn\\.json keeps 1 spent takedown unit`));
  fs.rmSync(path.join(c.data, "dist", "games-index.json"));
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), whole("is missing, and this is not a first run: floors\\.json records signed documents .*, 1 applied act is recorded, entries\\.json lists 1 accepted release, withdrawn\\.json keeps 1 spent takedown unit"));
  fs.rmSync(path.join(c.data, "acts"), { recursive: true });
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), whole("is missing, and this is not a first run: floors\\.json records signed documents \\([^)]*\\), entries\\.json lists 1 accepted release, withdrawn\\.json keeps 1 spent takedown unit"));
  const onlyActs = revoked();
  fs.rmSync(path.join(onlyActs.data, "dist"), { recursive: true });
  writeJson(path.join(onlyActs.data, "floors.json"), { kind: "games", index: 0, withdrawn: 0 });
  refusedUnchanged(onlyActs, () => onlyActs.sign({ now: T0 + DAY }), whole("is missing, and this is not a first run: 1 applied act is recorded, entries\\.json lists 1 accepted release, withdrawn\\.json keeps 1 spent takedown unit"));
  const onlyIndex = makeCatalogue();
  onlyIndex.sign();
  fs.rmSync(distFile(onlyIndex));
  writeJson(path.join(onlyIndex.data, "floors.json"), { kind: "games", index: 0, withdrawn: 0 });
  refusedUnchanged(onlyIndex, () => onlyIndex.sign({ now: T0 + DAY }), whole("is missing, and this is not a first run: dist/ holds a signed index"));

  // not JSON
  const d = revoked();
  fs.writeFileSync(distFile(d), kept.slice(0, 40));
  refusedUnchanged(d, () => d.sign({ now: T0 + DAY }), whole("cannot be read \\(.*\\)"));
  fs.writeFileSync(distFile(d), "null");
  refusedUnchanged(d, () => d.sign({ now: T0 + DAY }), whole("does not verify: not a JSON object .*"));

  // the row edited out of the kept list itself, to go with a state that dropped it: the signature no longer covers the body
  const e = revoked();
  const edited = e.dist("games-withdrawn.json");
  edited.signed.rows = [];
  writeJson(distFile(e), edited);
  editState(e, (w) => { w.rows = []; });
  refusedUnchanged(e, () => e.sign({ now: T0 + DAY }), whole("does not verify: no trusted key signed this document \\(trusted: astra-games-2026a, astra-games-2026b; it names astra-games-2026a\\)"));
  // signed, by a key that is not a games key of trust.json (here another kind's)
  const forged = signBoth({
    state: { ...loadState(e.data), withdrawn: { rows: [], held: [], lifts: [], spent: [] } }, seedLoaders: { loaders: [] }, previous: null, now: T0,
    kindKeys: { current: { ...e.kindKeys.current, public_key: e.commandsCurrent.publicB64 }, next: e.kindKeys.next },
    signers: selectSigners({ env: { GAMES_SIGNING_KEY_CURRENT: e.commandsCurrent.seedB64 }, floors: {}, now: T0, kindKeys: { current: { ...e.kindKeys.current, public_key: e.commandsCurrent.publicB64 }, next: e.kindKeys.next } }),
  });
  writeJson(distFile(e), forged.withdrawn);
  refusedUnchanged(e, () => e.sign({ now: T0 + DAY }), whole("does not verify: no trusted key signed this document .*"));

  // the list before the last one: correctly signed, and it does not carry the newest revoke
  const f = makeCatalogue();
  f.sign({ candidates: [candidate({ repo_id: REPO, slug: "peak-gi" })] });
  const before = fs.readFileSync(distFile(f), "utf8");
  f.sign({ acts: [revoke()] });
  fs.writeFileSync(distFile(f), before);
  editState(f, (w) => { w.rows = []; });
  refusedUnchanged(f, () => f.sign({ now: T0 + DAY }), whole(`is serial ${T0} and floors\\.json says the last list signed is ${T0 + 1}: one of the two is not from the last run`));
});

test("dist/ lost together with floors.json and acts/ is still not a first run: what a signing run wrote beside them says so", () => {
  const PREVIOUS = "^Error: E_STATE_PREVIOUS: dist/games-withdrawn\\.json is missing, and this is not a first run: ";
  const lose = (c, ...what) => { for (const f of ["dist", "floors.json", ...what]) fs.rmSync(path.join(c.data, f), { recursive: true, force: true }); };
  // the row dropped too, as a state lost and rebuilt would have it: the list it would sign is the one this guards against
  const c = revoked();
  lose(c, "acts");
  editState(c, (w) => { w.rows = []; });
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), new RegExp(`${PREVIOUS}entries\\.json lists 1 accepted release, withdrawn\\.json keeps 1 spent takedown unit; `));
  // with no release accepted, a lift is a trace, and a held takedown, and a spent key
  const d = makeCatalogue();
  d.sign();
  editState(d, (w) => { w.lifts = youngLifts(2); w.held = [{ ref: "act-h" }]; });
  writeJson(path.join(d.data, "floors.json"), { kind: "games", index: 0, withdrawn: 0, spent: { [INDEX_SCHEMA]: [{ key_id: "astra-games-2025z", public_key: throwawayKey().publicB64 }], [WITHDRAWN_SCHEMA]: [] } });
  fs.rmSync(path.join(d.data, "dist"), { recursive: true });
  refusedUnchanged(d, () => d.sign({ now: T0 + DAY }), new RegExp(`${PREVIOUS}floors\\.json records 1 spent key, withdrawn\\.json keeps 2 lifts, 1 held takedown; `));
  // and with every trace gone the data directory is a new catalogue's: it signs
  lose(d, "acts", "withdrawn.json");
  d.sign({ now: T0 + DAY });
  assert.deepEqual(listOf(d).rows, []);
});

test("the state, its list and floors.json put back together from an older run: the index signed beside them, then acts/, refuse it", () => {
  const c = makeCatalogue();
  c.sign({ candidates: [candidate({ repo_id: REPO, slug: "peak-gi" })] });
  const files = ["withdrawn.json", "dist/games-withdrawn.json", "floors.json"];
  const saved = Object.fromEntries([...files, "dist/games-index.json"].map((f) => [f, fs.readFileSync(path.join(c.data, f), "utf8")]));
  const revokeAct = revoke({}, T0 + 100);
  assert.deepEqual(c.sign({ acts: [revokeAct] }).refusedActs, []);
  assert.deepEqual(listOf(c).rows, [{ ...STICKY, at: T0 + 100 }]);
  const putBack = (fs_) => { for (const f of fs_) fs.writeFileSync(path.join(c.data, f), saved[f]); };
  // the review's reproduction: three files, consistent with each other
  putBack(files);
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), new RegExp(`^Error: E_STATE_PREVIOUS: dist/games-index\\.json is serial ${T0 + 1}, floors\\.json says index ${T0} and withdrawn ${T0}, and dist/games-withdrawn\\.json is serial ${T0}: signed in one step, they are one number`));
  // the index put back too: acts/ still records the revoke, by its ref
  putBack(["dist/games-index.json"]);
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), new RegExp(`^Error: E_STATE_ACTS: act-unaccounted: acts/000001\\.json \\(ref ${revokeAct.confirmation.ref}\\), a security revoke of repo ${REPO}  <=1\\.0\\.0, ${LOST}`));
  // and the service serving the act again does not bring it back: it was applied, once
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY, acts: [revokeAct] }), /E_STATE_ACTS/);
});

test("the index beside the list is missing, unreadable, or of another serial: refused, naming the numbers", () => {
  const c = revoked();
  const index = path.join(c.data, "dist", "games-index.json");
  const kept = fs.readFileSync(index, "utf8");
  fs.rmSync(index);
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), /^Error: E_STATE_PREVIOUS: dist\/games-index\.json is missing beside dist\/games-withdrawn\.json/);
  fs.writeFileSync(index, "{");
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), /^Error: E_STATE_PREVIOUS: dist\/games-index\.json cannot be read/);
  const env = JSON.parse(kept);
  writeJson(index, { ...env, signed: { ...env.signed, serial: env.signed.serial + 1 } });
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), new RegExp(`dist/games-index\\.json is serial ${T0 + 2}, floors\\.json says index ${T0 + 1} and withdrawn ${T0 + 1}`));
  // floors.json's two serials disagree with each other
  fs.writeFileSync(index, kept);
  const floors = c.state("floors.json");
  writeJson(path.join(c.data, "floors.json"), { ...floors, index: floors.index - 1 });
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), new RegExp(`dist/games-index\\.json is serial ${T0 + 1}, floors\\.json says index ${T0} and withdrawn ${T0 + 1}`));
  // the index and its floor agree with each other, and not with the list's
  const env2 = JSON.parse(kept);
  writeJson(index, { ...env2, signed: { ...env2.signed, serial: T0 + 2 } });
  writeJson(path.join(c.data, "floors.json"), { ...floors, index: T0 + 2 });
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), new RegExp(`dist/games-index\\.json is serial ${T0 + 2}, floors\\.json says index ${T0 + 2} and withdrawn ${T0 + 1}`));
  fs.writeFileSync(index, kept);
  writeJson(path.join(c.data, "floors.json"), floors);
  c.sign({ now: T0 + DAY });
});

test("a lift's record in the state edited to say it was not a security lift, or was applied long ago, is refused against acts/", () => {
  const c = revoked();
  assert.deepEqual(c.sign({ acts: [liftAct()] }).refusedActs, []);
  const lift = c.state("withdrawn.json").lifts[0];
  assert.equal(lift.sticky, true);
  const WHY = "was lifted by acts/000002\\.json \\(ref act-\\d+, applied at \\d+\\), and withdrawn\\.json keeps no record of that lift as a security lift applied then";
  const refused = new RegExp(`^Error: E_STATE_ACTS: act-unaccounted: acts/000001\\.json \\(ref act-\\d+\\), a security revoke of repo ${REPO}  <=1\\.0\\.0, ${WHY}`);
  for (const edit of [{ sticky: false }, { sticky: undefined }, { applied_at: lift.applied_at - LIFT_KEEP_SECONDS }, { lifts_at: lift.lifts_at + 1 }, { versions: "*" }]) {
    editState(c, (w) => { w.lifts = [{ ...lift, ...edit }]; });
    refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), refused);
  }
  editState(c, (w) => { w.lifts = []; });
  refusedUnchanged(c, () => c.sign({ now: T0 + DAY }), refused);
  // as the signer wrote it, it signs; and a year after it was applied, retention may drop it and acts/ does not ask for it
  editState(c, (w) => { w.lifts = [lift]; });
  c.sign({ now: T0 + DAY });
  editState(c, (w) => { w.lifts = []; });
  fs.rmSync(path.join(c.data, "dist", "games-withdrawn.json")); // the list's own rule is the other half (successorProblems); here acts/ alone
  const state = loadState(c.data);
  assert.deepEqual(actsUnaccounted(state, T0 + LIFT_KEEP_SECONDS), []);
  assert.equal(actsUnaccounted(state, T0 + LIFT_KEEP_SECONDS - 1).length, 1);
});

test("actsUnaccounted: a held revoke dropped by a lift is ended; a revoke still held is there; a lift recorded before lifted_refs is matched by subject and second", () => {
  const rec = (seq, type, payload, summary, applied_at = T0) => ({ ...act(type, payload), seq, applied_at, summary });
  const base = { repo_id: REPO, versions: "<=1.0.0", reason_code: "security" };
  const rv = rec(1, "M_REVOKE", base, { applied: 1, held: 0, at: T0 });
  const ref = rv.confirmation.ref;
  const state = (o = {}) => ({ acts: [rv], withdrawn: { rows: [], held: [], lifts: [], spent: [], ...o } });
  assert.match(actsUnaccounted(state(), T0)[0], new RegExp(`^act-unaccounted: acts/000001\\.json \\(ref ${ref}\\)`));
  assert.deepEqual(actsUnaccounted(state({ rows: [{ ...STICKY, act_ref: ref }] }), T0), []);
  assert.deepEqual(actsUnaccounted(state({ held: [{ row: { ...STICKY, act_ref: ref }, held_at: T0 }] }), T0), []);
  assert.equal(actsUnaccounted(state({ rows: [{ ...STICKY, act_ref: ref, cascade: true }] }), T0).length, 1, "a cascade row is not the act's own");
  assert.equal(actsUnaccounted(state({ rows: [{ ...STICKY, act_ref: ref, reason_code: "policy" }] }), T0).length, 1, "its own row, no longer a security revoke");
  assert.deepEqual(actsUnaccounted(state({ rows: [{ ...STICKY }] }), T0), [], "a row from before act_ref counts by its subject");
  assert.deepEqual(actsUnaccounted({ ...state(), acts: [rec(1, "M_REVOKE", { ...base, reason_code: "policy" }, { applied: 1, held: 0, at: T0 })] }, T0), [], "only a security revoke is sticky");
  // ended by a later lift
  const dropped = rec(2, "M_LIFT", { ...SUBJECT, lifts_at: T0 }, { lifted: [], lifted_refs: [], dropped_held: ["revoke"], dropped_held_refs: [ref] });
  assert.deepEqual(actsUnaccounted({ ...state(), acts: [rv, dropped] }, T0), []);
  assert.equal(actsUnaccounted({ ...state(), acts: [{ ...dropped, seq: 0 }, rv] }, T0).length, 1, "a lift recorded before the revoke ended nothing of it");
  const other = rec(2, "M_LIFT", { ...SUBJECT, lifts_at: T0 }, { lifted: ["revoke"], lifted_refs: ["act-other"] });
  assert.equal(actsUnaccounted({ ...state({ lifts: [{ ...LIFT, sticky: true, applied_at: T0 }] }), acts: [rv, other] }, T0).length, 1, "a lift of another act's row of the subject");
  // recorded before lifted_refs: by subject (the client's reading) and lifts_at = the revoke's row at
  const old = (o = {}) => rec(2, "M_LIFT", { ...SUBJECT, entry_id: undefined, lifts_at: T0, ...o }, { lifted: ["revoke"] });
  const kept = { lifts: [{ ...LIFT, sticky: true, applied_at: T0 }] };
  assert.deepEqual(actsUnaccounted({ ...state(kept), acts: [rv, old()] }, T0), []);
  assert.equal(actsUnaccounted({ ...state({ lifts: [{ ...LIFT, lifts_at: T0 + 1, sticky: true, applied_at: T0 }] }), acts: [rv, old({ lifts_at: T0 + 1 })] }, T0).length, 1, "a lift of the subject's row at another second, with its record");
  assert.equal(actsUnaccounted({ ...state(kept), acts: [rv, old({ versions: "*" })] }, T0).length, 1);
});

test("the previous list verifies under the keys this signer signed lists with: trust.json's two, a key floors.json records as spent for the list, and the keys it records as having signed it", () => {
  const c = revoked(); // signed by A alone
  const spentA = { key_id: "astra-games-2026a", public_key: c.current.publicB64 };
  // a ceremony drops A from trust.json; the ledger, and the record of who signed the list, still name it
  const kN1 = c.useTrust(c.promotedTrust(throwawayKey()));
  const { withdrawn_signers: signers, ...floors } = c.state("floors.json");
  assert.deepEqual(signers, [spentA], "the run that signed the list recorded its signers beside the floor");
  const state = () => loadState(c.data);
  const put = (f) => writeJson(path.join(c.data, "floors.json"), f);
  assert.deepEqual(lastWithdrawn({ dataDir: c.data, state: state(), kindKeys: kN1 }).body.rows, [STICKY]);
  // a floors.json from before that record: trust.json and the spent ledger only, as before
  put(floors);
  assert.throws(() => lastWithdrawn({ dataDir: c.data, state: state(), kindKeys: kN1 }), /^Error: E_STATE_PREVIOUS: dist\/games-withdrawn\.json does not verify: no trusted key signed this document \(trusted: astra-games-2026b, astra-games-2026c; it names astra-games-2026a\)/);
  // spent for the index only is not spent for the list
  put({ ...floors, spent: { [INDEX_SCHEMA]: [spentA], [WITHDRAWN_SCHEMA]: [] } });
  assert.throws(() => lastWithdrawn({ dataDir: c.data, state: state(), kindKeys: kN1 }), /does not verify/);
  // a bare key id (a ledger entry from before 2026-11-07) names no public key to verify under
  put({ ...floors, spent: { [INDEX_SCHEMA]: [], [WITHDRAWN_SCHEMA]: ["astra-games-2026a"] } });
  assert.throws(() => lastWithdrawn({ dataDir: c.data, state: state(), kindKeys: kN1 }), /does not verify/);
  put({ ...floors, spent: { [INDEX_SCHEMA]: [], [WITHDRAWN_SCHEMA]: [spentA] } });
  assert.deepEqual(lastWithdrawn({ dataDir: c.data, state: state(), kindKeys: kN1 }).body.rows, [STICKY]);
  // the record names the keys that signed: another key there verifies nothing, and a malformed one refuses
  put({ ...floors, withdrawn_signers: [{ key_id: "astra-games-2026a", public_key: throwawayKey().publicB64 }] });
  assert.throws(() => lastWithdrawn({ dataDir: c.data, state: state(), kindKeys: kN1 }), /does not verify/);
  for (const bad of [[], [{ key_id: "astra-games-2026a" }], [{ ...spentA, role: "current" }], ["astra-games-2026a"], { ...spentA }, null]) {
    put({ ...floors, withdrawn_signers: bad });
    assert.throws(() => lastWithdrawn({ dataDir: c.data, state: state(), kindKeys: kN1 }), /^Error: E_STATE_PREVIOUS: floors\.json withdrawn_signers is .*, not a non-empty list of \{key_id, public_key\}/, JSON.stringify(bad));
  }
});

test("an emergency re-key does not stop the run that ships a security revoke: neither old key in trust.json or the environment", () => {
  const c = makeCatalogue();
  c.sign({ candidates: [candidate({ repo_id: REPO, slug: "peak-gi" })] }); // A signs alone
  // both games seeds leaked from one environment: trust.json names two fresh keys, A and B are gone from it and from the env
  const d = throwawayKey();
  const e = throwawayKey();
  c.useTrust(c.trustWith([kindKeyRow("games", "current", "astra-games-2026d", d), kindKeyRow("games", "next", "astra-games-2026e", e)], { serial: 6 }));
  const r = c.sign({ env: { GAMES_SIGNING_KEY_CURRENT: d.seedB64 }, acts: [revoke()] });
  assert.deepEqual(r.refusedActs, []);
  assert.deepEqual(listOf(c).rows, [STICKY]);
  assert.deepEqual(c.dist("games-withdrawn.json").signatures.map((x) => x.key_id), ["astra-games-2026d"]);
  assert.deepEqual(c.state("floors.json").withdrawn_signers, [{ key_id: "astra-games-2026d", public_key: d.publicB64 }]);
  // and the next run holds that list to the one before as usual
  editState(c, (w) => { w.rows = []; });
  fs.rmSync(path.join(c.data, "acts"), { recursive: true });
  refusedUnchanged(c, () => c.sign({ env: { GAMES_SIGNING_KEY_CURRENT: d.seedB64 }, now: T0 + DAY }), VANISHED_ROW);
  // the review's case: A signed, a ceremony promotes B and adds C, only B in the environment
  const b = makeCatalogue();
  b.sign({ candidates: [candidate({ repo_id: REPO, slug: "peak-gi" })] });
  b.useTrust(b.promotedTrust(throwawayKey()));
  assert.deepEqual(b.sign({ env: { GAMES_SIGNING_KEY_CURRENT: b.next.seedB64 }, acts: [revoke()] }).refusedActs, []);
  assert.deepEqual(listOf(b).rows, [STICKY]);
});

test("a floors.json from before withdrawn_signers: one run reads without it, and writes it", () => {
  const c = makeCatalogue();
  c.sign();
  const { withdrawn_signers: _, ...legacy } = c.state("floors.json");
  writeJson(path.join(c.data, "floors.json"), legacy);
  c.sign();
  assert.deepEqual(c.state("floors.json").withdrawn_signers, [{ key_id: "astra-games-2026a", public_key: c.current.publicB64 }]);
});

// the rule itself, on two bodies

const prev = (rows, lifts = [], records = lifts) => ({ body: { serial: 77, rows, lifts }, lifts: records });
const next = (rows, lifts = []) => ({ rows, lifts });
const LIFT = { ...SUBJECT, lifts_at: T0, at: T0 + 60 };

test("successorProblems: a sticky row is kept or lifted, by the subject as a client reads it and by its at", () => {
  assert.deepEqual(successorProblems(null, next([]), T0), [], "no list was ever published");
  assert.throws(() => successorProblems(undefined, next([]), T0), /needs the withdrawn list published last, or null when none ever was/);
  assert.deepEqual(successorProblems(prev([STICKY]), next([STICKY]), T0), []);
  assert.deepEqual(successorProblems(prev([STICKY]), next([], [LIFT]), T0), []);
  assert.deepEqual(successorProblems(prev([STICKY]), next([]), T0), [
    `sticky-row-vanished: repo ${REPO}  <=1.0.0 at ${T0} is a security revoke in the list published before this one (serial 77), and this one neither carries that row nor lifts it; a client that applied it keeps it, and a fresh install would be offered what it revokes`,
  ]);
  // the client's reading of a subject: entry_id trimmed and lowercased, none equal to none only, versions byte for byte
  const named = { ...STICKY, entry_id: "Author/Peak-GI" };
  assert.deepEqual(successorProblems(prev([named]), next([{ ...named, entry_id: " author/peak-gi\t" }]), T0), [], "the same row, spelled as another act wrote it");
  assert.deepEqual(successorProblems(prev([named]), next([], [{ ...LIFT, entry_id: "AUTHOR/PEAK-GI" }]), T0), [], "the same subject in the lift");
  assert.deepEqual(successorProblems(prev([{ ...STICKY, entry_id: null }]), next([STICKY]), T0), [], "null is none");
  assert.match(successorProblems(prev([named]), next([STICKY]), T0)[0], /^sticky-row-vanished: repo 930000001 Author\/Peak-GI <=1\.0\.0 at /, "an entry is not no entry");
  assert.match(successorProblems(prev([named]), next([{ ...named, entry_id: "author/peak" }]), T0)[0], /^sticky-row-vanished: /);
  assert.match(successorProblems(prev([STICKY]), next([{ ...STICKY, versions: "<=1.0.0 " }]), T0)[0], /^sticky-row-vanished: /, "versions byte for byte");
  assert.match(successorProblems(prev([STICKY]), next([{ ...STICKY, repo_id: REPO + 1 }]), T0)[0], /^sticky-row-vanished: /);
  // the at is part of what a client holds, and of what a lift names
  assert.match(successorProblems(prev([STICKY]), next([{ ...STICKY, at: T0 + 1 }]), T0)[0], /^sticky-row-vanished: /);
  assert.match(successorProblems(prev([STICKY]), next([], [{ ...LIFT, lifts_at: T0 + 1 }]), T0)[0], /^sticky-row-vanished: /, "a lift of that subject's other row lifts another row");
  assert.match(successorProblems(prev([STICKY]), next([], [{ ...LIFT, lifts_at: T0 - 1, at: T0 }]), T0)[0], /^sticky-row-vanished: /);
  // still listed, as something a fresh install reads as less
  assert.match(successorProblems(prev([STICKY]), next([{ ...STICKY, act: "yank", floor_effect: "no-offer", reason_code: "broken" }]), T0)[0], /^sticky-row-vanished: /);
  // a row no client can key matches nothing
  const unreadable = { ...STICKY, entry_id: " " };
  assert.match(successorProblems(prev([unreadable]), next([unreadable], [{ ...LIFT, entry_id: " " }]), T0)[0], /^sticky-row-vanished: /);
  // rows that are not sticky owe nothing, each alone
  const banner = { ...STICKY, act: "deprecate", floor_effect: "no-offer", reason_code: "broken" };
  assert.deepEqual(successorProblems(prev([banner, { ...STICKY, reason_code: "policy" }, { ...STICKY, act: "yank", reason_code: "broken" }]), next([]), T0), []);
  // every vanished row is named
  assert.equal(successorProblems(prev([STICKY, { ...STICKY, versions: "*", at: T0 + 9 }]), next([]), T0).length, 2);
});

test("successorProblems: a lift stays unless retention may have dropped it, read from the state's record of it", () => {
  const record = (o = {}) => ({ ...LIFT, applied_at: T0, by: "mod-1", reason_text: "x", lifted: ["revoke"], sticky: true, ...o });
  const now = T0 + 400 * DAY;
  const gone = (records, at = now) => successorProblems(prev([], [LIFT], records), next([]), at);
  assert.deepEqual(successorProblems(prev([], [LIFT], [record()]), next([], [LIFT]), now), []);
  assert.deepEqual(successorProblems(prev([], [LIFT], [record()]), next([], [{ ...LIFT, entry_id: null, at: T0 + 61 }]), now), [], "kept is the subject and what it lifts");
  assert.deepEqual(gone([record({ sticky: false, lifted: ["yank"] })], T0 + 61), [], "no client needs the lift of a row that was not sticky");
  assert.deepEqual(gone([record()]), [], "applied 400 days ago");
  assert.deepEqual(gone([record()], T0 + LIFT_KEEP_SECONDS), [], "365 days to the second, as retention counts");
  assert.deepEqual(gone([record()], T0 + LIFT_KEEP_SECONDS - 1), [
    `sticky-lift-vanished: repo ${REPO}  <=1.0.0 at ${T0} is lifted in the list published before this one (serial 77), and this one does not carry that lift; it lifted a security revoke and the signer applied it less than 365 days ago; a client that has not read it yet would keep the revoke for good`,
  ]);
  // aged from when the signer applied it, never from its own at
  assert.match(gone([record({ at: T0 - 500 * DAY, applied_at: now - DAY })])[0], /^sticky-lift-vanished: /);
  assert.deepEqual(gone([record({ applied_at: undefined })]), [], "a record from before applied_at is aged by its at");
  // what the record does not say is read the safe way
  assert.match(gone([record({ sticky: undefined })], T0 + 61)[0], /^sticky-lift-vanished: /, "no `sticky`: sticky");
  assert.match(gone([])[0], /^sticky-lift-vanished: .*; the state has no record of it, so it is read as a young lift of a security revoke; /);
  assert.match(gone([record({ lifts_at: T0 + 1 })])[0], /the state has no record of it/, "another row's lift is not its record");
  assert.match(gone([record({ versions: "*" })])[0], /the state has no record of it/);
  assert.match(gone([record({ sticky: false }), record()], T0 + 61)[0], /^sticky-lift-vanished: /, "two records of it: every one must let it go");
  // a row coming back does not stand in for its lift
  assert.match(successorProblems(prev([], [LIFT], [record()]), next([STICKY]), T0 + 61)[0], /^sticky-lift-vanished: /);
});

test("the trial refuses, as an act, one whose applying drops what the last list still owes; what the state had already lost is not the act's", () => {
  const c = revoked();
  editState(c, (w) => { w.lifts = [...youngLifts(LIFTS_MAX - 1), { ...youngLifts(1)[0], versions: "<7.7.7", sticky: false }]; });
  c.sign();
  const state = loadState(c.data);
  const previous = lastWithdrawn({ dataDir: c.data, state, kindKeys: c.kindKeys });
  const o = { now: T0, reserved: undefined, seedLoaders: { add: [], remove: [] } };
  // as the run has it: the lift of a row that was not sticky makes room for the new lift
  assert.equal(tryAct(liftAct(), state, { ...o, previous }).problems, undefined);
  // had that lift been of a security revoke, applying the act would drop a lift clients still need
  const owed = { ...previous, lifts: previous.lifts.map((l) => ({ ...l, sticky: true })) };
  assert.deepEqual(tryAct(liftAct(), state, { ...o, previous: owed }).problems, [
    `applied, this act would leave a withdrawn list the signer refuses to sign: sticky-lift-vanished: repo 5  <7.7.7 at ${T0 - 9 * DAY} is lifted in the list published before this one (serial ${T0 + 2}), and this one does not carry that lift; it lifted a security revoke and the signer applied it less than 365 days ago; a client that has not read it yet would keep the revoke for good`,
  ]);
  assert.throws(() => tryAct(liftAct(), state, o), /needs the withdrawn list published last/, "the trial never runs without it");
  // introduced: after, not before
  const lost = structuredClone(state);
  lost.withdrawn.rows = [];
  assert.match(listProblemsIntroduced(state, lost, T0, previous)[0], /^sticky-row-vanished: /);
  assert.deepEqual(listProblemsIntroduced(lost, lost, T0, previous), [], "already lost is not this act's doing");
  assert.equal(tryAct(act("M_DEPRECATE", { repo_id: REPO, versions: "<2.0.0", reason_code: "broken" }), lost, { ...o, previous }).problems, undefined, "the act is applied, and the run stops at signing");
  // and signing is where it stops
  const signers = selectSigners({ env: c.env, floors: state.floors, kindKeys: c.kindKeys, now: T0 });
  assert.throws(() => signBoth({ state: lost, seedLoaders: { loaders: [] }, signers, kindKeys: c.kindKeys, now: T0, previous }), /^Error: E_SELF_VERIFY: withdrawn: sticky-row-vanished: /);
  assert.throws(() => signBoth({ state: lost, seedLoaders: { loaders: [] }, signers, kindKeys: c.kindKeys, now: T0 }), /needs the withdrawn list published last/);
  assert.equal(signBoth({ state, seedLoaders: { loaders: [] }, signers, kindKeys: c.kindKeys, now: T0, previous }).withdrawn.signed.rows.length, 1);
});

// ── first-party repositories in bindings.json, so the service polls them ──

test("a sign run with nothing to sign writes one token-less row per first-party.json repository, the service mirror's shape", () => {
  const c = makeCatalogue();
  const fp = JSON.parse(fs.readFileSync(path.join(c.root, "first-party.json"), "utf8"));
  const report = c.sign();
  const rows = c.state("bindings.json");
  assert.deepEqual(Object.keys(rows).sort(), fp.repos.map((r) => String(r.repository_id)).sort());
  assert.deepEqual(report.firstPartyBound.sort(), fp.repos.map((r) => r.repository_id).sort());
  for (const r of fp.repos) {
    // plugins-server games/bindings.rs FileBinding: account, repo_id, repo_owner_id, binding_token, bound_at — the key
    // is the repo_id, and a null binding_token is what the mirror reads as first party
    assert.deepEqual(rows[String(r.repository_id)], { account: fp.publisher_account, repo_id: r.repository_id, repo_owner_id: r.repository_owner_id, binding_token: null, bound_at: T0, first_party: true });
  }
});

test("first-party rows: a later run keeps bound_at, a repository taken out of first-party.json loses its row, community rows are untouched", () => {
  const c = makeCatalogue();
  c.sign();
  const file = path.join(c.data, "bindings.json");
  const community = { account: "author", repo_id: 930000001, repo_owner_id: 800000001, binding_token: "authorsToken_0123456789abcdef", bound_at: T0 };
  writeJson(file, { ...c.state("bindings.json"), [String(community.repo_id)]: community });
  const again = c.sign({ now: T0 + 60 });
  assert.deepEqual(again.firstPartyBound, [], "nothing changed, nothing rewritten");
  assert.equal(c.state("bindings.json")["1409552680"].bound_at, T0);

  const fpFile = path.join(c.root, "first-party.json");
  const fp = JSON.parse(fs.readFileSync(fpFile, "utf8"));
  fs.writeFileSync(fpFile, JSON.stringify({ ...fp, repos: fp.repos.filter((r) => r.repository_id !== 1409552680) }));
  const dropped = c.sign({ now: T0 + 120 });
  assert.deepEqual(dropped.firstPartyBound, [1409552680]);
  const rows = c.state("bindings.json");
  assert.equal(rows["1409552680"], undefined);
  assert.deepEqual(rows[String(community.repo_id)], community);
  assert.equal(Object.keys(rows).length, fp.repos.length, "seven first-party rows and the community one");
});

test("first-party rows: a row with a token line, or with another owner id, on a first-party repository is replaced", () => {
  const state = { bindings: {
    "1409552680": { account: "someone", repo_id: 1409552680, repo_owner_id: 800000001, binding_token: "someonesToken_0123456789abcdef", bound_at: 1 },
    "1409552749": { account: "mihailinl", repo_id: 1409552749, repo_owner_id: 1, binding_token: null, bound_at: 1, first_party: true },
  } };
  const fp = { publisher_account: "mihailinl", repos: [
    { repository_id: 1409552680, repository_owner_id: 193032699 },
    { repository_id: 1409552749, repository_owner_id: 193032699 },
    { repository_id: 0, repository_owner_id: 193032699 },
  ] };
  assert.deepEqual(syncFirstPartyBindings(state, fp, T0), [1409552680, 1409552749]);
  for (const id of ["1409552680", "1409552749"]) assert.deepEqual(state.bindings[id], { account: "mihailinl", repo_id: Number(id), repo_owner_id: 193032699, binding_token: null, bound_at: T0, first_party: true });
  assert.equal(state.bindings["0"], undefined, "a row that is not a repository id is never written");
});

// ── excluded.json: a repository kept out of the index for a while ──────────

test("excluded.json takes every release of a repository out of the signed index, the state keeps them, and removing the row brings them back", () => {
  const c = makeCatalogue();
  const kept = candidate({ account: "knlce", slug: "valheim", appid: 892970 });
  const hidden = candidate({ account: "friend", slug: "valheim-friend", appid: 892970 });
  const hiddenLater = candidate({ account: "friend", slug: "valheim-friend", appid: 892970, repo_id: hidden.entry.publisher.repo_id, version: "1.0.1" });
  c.sign({ candidates: [kept, hidden, hiddenLater] });
  const ids = () => c.dist("games-index.json").signed.entries.map((e) => `${e.id}@${e.version}`).sort();
  assert.deepEqual(ids(), ["friend/valheim-friend@1.0.0", "friend/valheim-friend@1.0.1", "knlce/valheim@1.0.0"]);

  const row = { repo_id: hidden.entry.publisher.repo_id, entry_id: "friend/valheim-friend", since: "2026-12-10", requested_by: "test", reason: "two integrations for one game", restore_when: "never in this test" };
  fs.writeFileSync(path.join(c.root, "excluded.json"), JSON.stringify({ schema: "astra.games.excluded/1", rows: [row] }));
  c.sign();
  assert.deepEqual(ids(), ["knlce/valheim@1.0.0"], "both releases of the excluded repository left the index");
  const listed = c.state("entries.json").filter((e) => e.meta.status === "listed").map((e) => e.entry.id);
  assert.equal(listed.filter((id) => id === "friend/valheim-friend").length, 2, "the state still holds them");

  fs.rmSync(path.join(c.root, "excluded.json"));
  c.sign();
  assert.deepEqual(ids(), ["friend/valheim-friend@1.0.0", "friend/valheim-friend@1.0.1", "knlce/valheim@1.0.0"], "they come back with the next signing");
});

test("excluded.json: a row without its reason or its end, a bad repo_id or a repeated one is refused before anything is signed", () => {
  const base = { repo_id: 123, entry_id: "a/b", since: "2026-12-10", requested_by: "test", reason: "r", restore_when: "w" };
  for (const [rows, says] of [
    [[{ ...base, restore_when: "" }], "restore_when"],
    [[{ ...base, reason: undefined }], "reason"],
    [[{ ...base, repo_id: "123" }], "repo_id"],
    [[base, { ...base }], "appears twice"],
  ]) {
    const c = makeCatalogue();
    c.sign({ candidates: [candidate({ slug: "x1" })] });
    const before = fs.readFileSync(path.join(c.data, "dist", "games-index.json"), "utf8");
    fs.writeFileSync(path.join(c.root, "excluded.json"), JSON.stringify({ schema: "astra.games.excluded/1", rows }));
    assert.throws(() => c.sign({ candidates: [candidate({ slug: "x2" })] }), (e) => String(e.message).includes(says), says);
    assert.equal(fs.readFileSync(path.join(c.data, "dist", "games-index.json"), "utf8"), before, `${says}: the signed index did not move`);
  }
  assert.throws(() => excludedRepoIds({ schema: "astra.games.excluded/0", rows: [] }), /schema must be/);
  assert.equal(excludedRepoIds(null).size, 0);
});

// Every sign and resign run reads the committed file and refuses a bad one, so
// a bad edit merged to main would stop re-signing (and the 8-day expiry with
// it): the file this repository carries is held to the rules here, in CI.
test("the excluded.json this repository carries passes the rules the signer holds it to", () => {
  const root = path.join(path.dirname(new URL(import.meta.url).pathname), "..");
  const { excluded } = loadPolicy(root);
  assert.notEqual(excluded, null, "excluded.json is missing from the repository root");
  const ids = excludedRepoIds(excluded);
  assert.equal(ids.size, excluded.rows.length);
});

// ── a first-party hold settles itself once its pin lands ─────────────────
//
// The service never leases a held release again, so a release published before
// its pin merged stayed held forever; the signer admits it from first-party.json.

const FP_PEAK = { account: "mihailinl", slug: "astra-peak", repo_id: 1409552680, owner_id: 193032699, first_party: true };
const UNPINNED = [{ code: "H_FIRST_PARTY_UNPINNED", message: "no pin" }];

function heldFirstParty(over = {}) {
  const c = makeCatalogue();
  const held = candidate({ ...FP_PEAK, version: "9.9.9", verdict: "hold", findings: UNPINNED, ...over });
  assert.equal(c.sign({ candidates: [held] }).accepted[0].result, "held");
  const fpFile = path.join(c.root, "first-party.json");
  const fp = JSON.parse(fs.readFileSync(fpFile, "utf8"));
  const pin = (sha256) => {
    const s = held.entry.source;
    fp.pins.push({ repository_id: s.repo_id, tag: s.release_tag, asset: s.asset, sha256 });
    fs.writeFileSync(fpFile, JSON.stringify(fp));
  };
  return { c, held, fp, fpFile, pin, sha: held.entry.source.sha256 };
}
const indexIds = (c) => c.dist("games-index.json").signed.entries.map((e) => `${e.id}@${e.version}`);

test("a held first-party release is admitted by the run after its matching pin lands", () => {
  const { c, pin, sha } = heldFirstParty();
  pin(sha);
  const r = c.sign({ now: T0 + 10 });
  assert.deepEqual(r.pinnedHoldsAdmitted.map((a) => [a.hold_id, a.result]), [["1409552680@v9.9.9", "listed"]]);
  assert.deepEqual(c.state("holds.json"), []);
  assert.deepEqual(indexIds(c), ["mihailinl/astra-peak@9.9.9"]);
  const e = c.state("entries.json")[0];
  assert.equal(e.meta.released_by, "first-party-pin");
  assert.equal(e.entry.publisher.account, "mihailinl");
});

test("a re-sign with no candidates and no acts admits the pinned hold", () => {
  const { c, pin, sha } = heldFirstParty();
  pin(sha);
  const r = c.sign({ now: T0 + 10, candidates: [], acts: [] });
  assert.equal(r.pinnedHoldsAdmitted.length, 1);
  assert.deepEqual(indexIds(c), ["mihailinl/astra-peak@9.9.9"]);
});

test("a hold with no pin stays held", () => {
  const { c } = heldFirstParty();
  const r = c.sign({ now: T0 + 10 });
  assert.deepEqual(r.pinnedHoldsAdmitted, []);
  assert.equal(c.state("holds.json").length, 1);
  assert.deepEqual(indexIds(c), []);
});

test("require_pin:false is not a pin: the hold stays", () => {
  const { c, fp, fpFile } = heldFirstParty();
  fp.rule.require_pin = false;
  fs.writeFileSync(fpFile, JSON.stringify(fp));
  assert.deepEqual(c.sign({ now: T0 + 10 }).pinnedHoldsAdmitted, []);
  assert.equal(c.state("holds.json").length, 1);
});

test("a pin that disagrees with the held bytes leaves the hold, with a warning, and the run still signs", () => {
  const { c, pin } = heldFirstParty();
  pin("a".repeat(64));
  const r = c.sign({ now: T0 + 10 });
  assert.deepEqual(r.pinnedHoldsAdmitted, []);
  assert.equal(c.state("holds.json").length, 1);
  assert.ok(r.warnings.some((w) => /1409552680@v9\.9\.9 stays held.*E_PIN_MISMATCH|pins .*astra-gi\.zip/.test(w)), JSON.stringify(r.warnings));
  assert.equal(c.dist("games-index.json").signed.issued_at, T0 + 10);
});

test("a hold with another code beside the unpinned one stays", () => {
  const { c, pin, sha } = heldFirstParty({ findings: [...UNPINNED, { code: "R_BINDING_CHANGED", message: "moved" }] });
  pin(sha);
  assert.deepEqual(c.sign({ now: T0 + 10 }).pinnedHoldsAdmitted, []);
  assert.equal(c.state("holds.json").length, 1);
});

test("a community hold with the sole unpinned code stays, pin or not", () => {
  const c = makeCatalogue();
  const held = candidate({ account: "mihailinl", slug: "astra-peak", repo_id: 1409552680, owner_id: 193032699, first_party: false, verdict: "hold", findings: UNPINNED });
  c.sign({ candidates: [held] });
  const fpFile = path.join(c.root, "first-party.json");
  const fp = JSON.parse(fs.readFileSync(fpFile, "utf8"));
  const s = held.entry.source;
  fp.pins.push({ repository_id: s.repo_id, tag: s.release_tag, asset: s.asset, sha256: s.sha256 });
  fs.writeFileSync(fpFile, JSON.stringify(fp));
  assert.deepEqual(c.sign({ now: T0 + 10 }).pinnedHoldsAdmitted, []);
  assert.equal(c.state("holds.json").length, 1);
});

test("a hold whose repository owner differs from the first-party.json row stays", () => {
  const { c, pin, sha } = heldFirstParty({ owner_id: 999 });
  pin(sha);
  assert.deepEqual(c.sign({ now: T0 + 10 }).pinnedHoldsAdmitted, []);
  assert.equal(c.state("holds.json").length, 1);
});

test("an admission acceptCandidate refuses leaves the hold and is a warning, not a result", () => {
  const { c, pin, sha } = heldFirstParty();
  pin(sha);
  // the same version reached the catalogue by another path meanwhile
  const held = c.state("holds.json");
  c.sign({ candidates: [candidate({ ...FP_PEAK, version: "9.9.9" })], now: T0 + 5 });
  // accepting it cleared the hold itself (same hold id), so seed the hold back
  fs.writeFileSync(path.join(c.data, "holds.json"), JSON.stringify(held));
  const r = c.sign({ now: T0 + 10 });
  assert.deepEqual(r.pinnedHoldsAdmitted, []);
  assert.ok(r.warnings.some((w) => /1409552680@v9\.9\.9 stays held: .*already in the catalogue/.test(w)), JSON.stringify(r.warnings));
  assert.equal(c.state("holds.json").length, 1);
});

test("a hold for a game moderators refused stays held, with a warning", () => {
  const { c, pin, sha } = heldFirstParty();
  pin(sha);
  const moderation = { ...c.state("moderation.json"), games: [{ store: "steam", id: 4000001, refuse: { reason: "the developer asked" } }] };
  fs.writeFileSync(path.join(c.data, "moderation.json"), JSON.stringify(moderation));
  const r = c.sign({ now: T0 + 10 });
  assert.deepEqual(r.pinnedHoldsAdmitted, []);
  assert.ok(r.warnings.some((w) => /stays held: E_GAME_REFUSED/.test(w)), JSON.stringify(r.warnings));
  assert.equal(c.state("holds.json").length, 1);
  assert.deepEqual(indexIds(c), []);
});

test("a fresh candidate for a refused game is refused by the signer too", () => {
  const c = makeCatalogue();
  c.sign();
  const moderation = { ...c.state("moderation.json"), games: [{ store: "steam", id: 4000001, refuse: { reason: "the developer asked" } }] };
  fs.writeFileSync(path.join(c.data, "moderation.json"), JSON.stringify(moderation));
  const r = c.sign({ candidates: [candidate()], now: T0 + 10 });
  assert.equal(r.accepted[0].result, "refused");
  assert.match(r.accepted[0].reason, /E_GAME_REFUSED/);
});

test("an admission that would leave a withdrawn list the signer refuses stays held; the run still signs", () => {
  const { c, pin, sha } = heldFirstParty();
  // a second entry id in the repository, and a repository-wide row naming no entry_id: admitting makes it ambiguous (R43)
  c.sign({ candidates: [candidate({ ...FP_PEAK, slug: "astra-peak", version: "9.0.0" })], now: T0 + 1 });
  c.sign({ acts: [act("M_YANK", { repo_id: FP_PEAK.repo_id, versions: "9.0.0", reason_code: "policy", reason_text: "x" }, T0 + 2)], now: T0 + 3 });
  pin(sha);
  const hold = c.state("holds.json")[0];
  hold.candidate.entry.id = "mihailinl/astra-peak-two";
  hold.candidate.meta.manifest_id = "mihailinl.astra-peak-two";
  fs.writeFileSync(path.join(c.data, "holds.json"), JSON.stringify([hold]));
  const r = c.sign({ now: T0 + 10 });
  assert.deepEqual(r.pinnedHoldsAdmitted, []);
  assert.ok(r.warnings.some((w) => /stays held: /.test(w) && /R43|withdrawn list/.test(w)), JSON.stringify(r.warnings));
  assert.equal(c.state("holds.json").length, 1);
  assert.equal(c.dist("games-index.json").signed.issued_at, T0 + 10);
});

test("the pinned admission and an accepted M_RELEASE_HOLD write the same entry row", () => {
  const viaPin = heldFirstParty();
  viaPin.pin(viaPin.sha);
  viaPin.c.sign({ now: T0 + 10 });
  const viaAct = heldFirstParty();
  viaAct.c.sign({ acts: [act("M_RELEASE_HOLD", { hold_id: "1409552680@v9.9.9", decision: "accept" }, T0 + 10)], now: T0 + 10 });
  const row = (x) => { const e = x.c.state("entries.json"); assert.equal(e.length, 1); const { released_by, ...meta } = e[0].meta; return { entry: e[0].entry, meta, released_by }; };
  const a = row(viaPin);
  const b = row(viaAct);
  assert.equal(a.released_by, "first-party-pin");
  assert.equal(b.released_by, "mod-1");
  assert.deepEqual(a.entry, b.entry);
  assert.deepEqual(a.meta, b.meta);
});

// ── the pin must name THIS release; only the sole unpinned code is settled ──

const seedHolds = (c, mutate) => {
  const holds = c.state("holds.json");
  mutate(holds[0]);
  fs.writeFileSync(path.join(c.data, "holds.json"), JSON.stringify(holds));
};
const addPin = (c, row) => {
  const fpFile = path.join(c.root, "first-party.json");
  const fp = JSON.parse(fs.readFileSync(fpFile, "utf8"));
  fp.pins.push(row);
  fs.writeFileSync(fpFile, JSON.stringify(fp));
};

for (const [name, change] of [
  ["another repository_id", { repository_id: 1408152993 }],
  ["another asset name", { asset: "other.zip" }],
  ["another tag", { tag: "v9.9.8" }],
]) {
  test(`a pin with ${name} (same digest) does not admit the hold`, () => {
    const { c, held, sha } = heldFirstParty();
    const s = held.entry.source;
    addPin(c, { repository_id: s.repo_id, tag: s.release_tag, asset: s.asset, sha256: sha, ...change });
    const r = c.sign({ now: T0 + 10 });
    assert.deepEqual(r.pinnedHoldsAdmitted, []);
    assert.equal(c.state("holds.json").length, 1);
    assert.deepEqual(c.state("entries.json"), []);
    assert.deepEqual(indexIds(c), []);
  });
}

test("a first-party hold whose only code is R_BINDING_CHANGED stays held beside a matching pin", () => {
  const { c, pin, sha } = heldFirstParty();
  seedHolds(c, (h) => { h.codes = ["R_BINDING_CHANGED"]; h.candidate.findings = [{ code: "R_BINDING_CHANGED", message: "moved" }]; });
  pin(sha);
  const r = c.sign({ now: T0 + 10 });
  assert.deepEqual(r.pinnedHoldsAdmitted, []);
  assert.equal(c.state("holds.json").length, 1);
  assert.deepEqual(c.state("entries.json"), []);
});

test("a throw from verify leaves the state untouched and is a warning", async () => {
  const { admitPinnedHolds } = await import("../lib/accept.mjs");
  const { c, pin, sha } = heldFirstParty();
  pin(sha);
  const state = loadState(c.data);
  const before = structuredClone(state);
  const policy = loadPolicy(c.root);
  const r = admitPinnedHolds(state, { reserved: loadReserved(), now: T0 + 10, firstParty: policy.firstParty, verify: () => { throw new Error("boom"); } });
  assert.deepEqual(r.admitted, []);
  assert.ok(r.warnings.some((w) => w.includes("1409552680@v9.9.9") && /boom/.test(w)), JSON.stringify(r.warnings));
  assert.deepEqual(r.state, before);
  assert.deepEqual(state, before);
});

test("a throw inside acceptCandidate leaves the state untouched, and the run still signs", () => {
  const { c, pin, sha } = heldFirstParty();
  pin(sha);
  seedHolds(c, (h) => { h.candidate.findings = null; }); // the findings filter throws on a copy
  const files = ["holds.json", "entries.json", "bindings.json"].map((f) => fs.existsSync(path.join(c.data, f)) ? c.state(f) : null);
  const serial = c.dist("games-index.json").signed.serial;
  const r = c.sign({ now: T0 + 10 });
  assert.deepEqual(r.pinnedHoldsAdmitted, []);
  assert.ok(r.warnings.some((w) => w.includes("1409552680@v9.9.9")), JSON.stringify(r.warnings));
  assert.deepEqual(["holds.json", "entries.json", "bindings.json"].map((f) => c.state(f)), files);
  assert.ok(c.dist("games-index.json").signed.serial > serial, "dist was written and the serial moved");
});
