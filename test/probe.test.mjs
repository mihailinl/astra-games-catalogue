// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Minice — https://minice.ai
//
// lib/probe.mjs against gi-probe 0.9.1's REAL interface: every command line
// it builds is one main.rs at v0.9.1 accepts (test/gi-probe-v091.mjs, frozen
// from `git show v0.9.1:src/bin/gi-probe/main.rs`), and anything that is not
// the pinned build's report of the input is ProbeUnavailable. No real
// gi-probe runs here: fixtures/gi-probe/fake-gi-probe.mjs answers in its place.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

import {
  ASTRA_027_SOURCES, ProbeUnavailable, binaryProbe, checkArgv, compatArgv, compatSourceFor, readPin, readReport, validateDescriptorArgv,
} from "../lib/probe.mjs";
import { gameFilesOf, linkOf } from "../lib/model.mjs";
import { readTomlFile } from "../lib/schemas.mjs";
import { ACCEPTS, COMPAT_027, TAG, TOOL, parseLikeMain } from "./gi-probe-v091.mjs";
import { FAKE_GI_PROBE, PIN_091, ROOT, fakeProbe, makeZip, tmpdir } from "./helpers.mjs";

/** Every command line lib/probe.mjs can build, one per shape. */
function everyArgv() {
  const zip = "/w/astra-gi.zip";
  return [
    checkArgv({ zip, firstParty: false, loaders: "/w/gi-probe-loaders.json" }),
    checkArgv({ zip, firstParty: true, loaders: "/w/gi-probe-loaders.json" }),
    validateDescriptorArgv({ file: "/w/astra-gi.toml", firstParty: false }),
    validateDescriptorArgv({ file: "/w/astra-gi.toml", firstParty: true }),
    compatArgv({ zip, source: "astra.peak", tag: "v1.0.0", asset: "astra-gi.zip", sha256: "a".repeat(64), prerelease: false }),
    compatArgv({ zip, source: "astra.peak", tag: "v1.0.0", asset: "astra-gi.zip", sha256: "a".repeat(64), prerelease: true }),
  ];
}

test(`every command line lib/probe.mjs builds is one gi-probe ${TAG}'s main.rs accepts`, () => {
  const used = new Set();
  for (const argv of everyArgv()) {
    const p = parseLikeMain(argv);
    assert.ok(p.ok, `gi-probe ${TAG} refuses \`gi-probe ${argv.join(" ")}\`: ${p.detail}`);
    used.add(p.sub);
  }
  // capture and pick are never ingest's
  assert.deepEqual([...used].sort(), ["check", "compat", "validate-descriptor"]);
  // and the frozen reading refuses what 0.9.1 refuses (main.rs l.419, l.541)
  assert.equal(parseLikeMain(["ingest", "--zip", "z", "--loaders", "l", "--json"]).ok, false);
  assert.equal(parseLikeMain(["check", "z", "--json"]).ok, false);
  assert.equal(parseLikeMain(["check", "--zip", "z"]).ok, false);
  assert.equal(parseLikeMain(["check", "z", "--provenance", "astra"]).ok, false);
  assert.equal(parseLikeMain(["compat", "--zip", "z", "--source", "astra.peak"]).ok, false, "compat needs --tag");
});

test("lib/probe.mjs's Astra 0.2.7 sources are compat-0.2.7.json's, and compat runs for a first-party 0.2.7 source of its own repository only", () => {
  assert.deepEqual(ASTRA_027_SOURCES.map((s) => ({ ...s })), COMPAT_027.sources.map(({ id, repo_id, asset }) => ({ id, repo_id, asset })));
  assert.equal(compatSourceFor({ firstParty: true, manifestId: "astra.peak", repoId: 1409552680, asset: "astra-gi.zip" }), "astra.peak");
  assert.equal(compatSourceFor({ firstParty: false, manifestId: "astra.peak", repoId: 1409552680, asset: "astra-gi.zip" }), null);
  assert.equal(compatSourceFor({ firstParty: true, manifestId: "astra.peak", repoId: 1409552749, asset: "astra-gi.zip" }), null, "another repository");
  assert.equal(compatSourceFor({ firstParty: true, manifestId: "astra.unity-il2cpp", repoId: 1408152993, asset: "astra-gi.zip" }), null, "another asset");
  assert.equal(compatSourceFor({ firstParty: true, manifestId: "astra.new-game", repoId: 1409552680, asset: "astra-gi.zip" }), null);
});

test("gi-probe.json pins the build the tests hold the fake to, and fetch-gi-probe reads its source tree", () => {
  const pin = readPin();
  assert.equal(pin.schema, "astra.games.gi-probe/1");
  assert.equal(pin.source_tree_sha256, TOOL.source_tree_sha256);
  assert.ok(pin.version === null || pin.version === TOOL.version, "a re-pin re-reads the tag and re-freezes test/gi-probe-v091.mjs");
  assert.deepEqual(PIN_091, TOOL);
});

test("an unknown subcommand, as 0.9.1 answers it (exit 2, error.usage), is ProbeUnavailable", async () => {
  const probe = fakeProbe();
  const zip = path.join(tmpdir(), "astra-gi.zip");
  fs.writeFileSync(zip, makeZip({ "astra-gi.toml": "schema = 1\n" }));
  await assert.rejects(probe.run("ingest", ["ingest", "--zip", zip, "--loaders", "l.json", "--json"]), (e) => e instanceof ProbeUnavailable && /exit 2, usage: unknown subcommand "ingest"/.test(e.message));
  // an option 0.9.1 does not know is the same (main.rs l.419)
  await assert.rejects(probe.run("check", ["check", zip, "--json"]), (e) => e instanceof ProbeUnavailable && /unknown option --json/.test(e.message));
  // --loaders that is not a bare array: exit 2, io (check.rs l.132-147)
  const obj = path.join(tmpdir(), "loaders.json");
  fs.copyFileSync(path.join(ROOT, "loaders.json"), obj);
  await assert.rejects(probe.run("check", checkArgv({ zip, firstParty: false, loaders: obj })), (e) => e instanceof ProbeUnavailable && /exit 2, io: .*loaders\[\]/.test(e.message));
});

test("readReport: only the pinned build's report of the subcommand asked is read", () => {
  const ok = { schema: "astra.gi-probe/1", tool: { ...TOOL }, subcommand: "validate-descriptor", verdict: "pass", input: {}, spec: {}, descriptor: { sha256: "a".repeat(64), codes: {} }, negative_folders: [], notices: [], findings: [] };
  const read = (r, code = 0, pin = PIN_091) => readReport("validate-descriptor", { stdout: typeof r === "string" ? r : JSON.stringify(r), code }, pin);
  assert.equal(read(ok).descriptor.sha256, "a".repeat(64));
  const unavailable = (r, code, pin, why) => assert.throws(() => read(r, code, pin), (e) => e instanceof ProbeUnavailable, why);
  unavailable("", 0, PIN_091, "empty stdout");
  unavailable("not json", 1, PIN_091, "not JSON");
  unavailable({ ...ok, schema: "astra.gi-probe/0" }, 0, PIN_091, "schema");
  unavailable({ schema: "astra.gi-probe/1", tool: { ...TOOL }, subcommand: "validate-descriptor", error: { code: "usage", detail: "validate-descriptor takes one file" } }, 2, PIN_091, "exit 2");
  unavailable(ok, 2, PIN_091, "exit 2 with a report");
  unavailable(ok, 101, PIN_091, "a panic's exit");
  unavailable({ ...ok, tool: { ...TOOL, version: "0.4.9" } }, 0, PIN_091, "version");
  unavailable({ ...ok, tool: { version: "0.9.1" } }, 0, PIN_091, "no source tree");
  unavailable(ok, 0, { version: "0.5.2" }, "the pin moved");
  unavailable({ ...ok, subcommand: "check" }, 0, PIN_091, "another subcommand");
  unavailable(ok, 1, PIN_091, "exit 1 with a pass");
  unavailable({ ...ok, verdict: "fail" }, 1, PIN_091, "fail without findings");
  unavailable({ ...ok, findings: [{ code: "x", level: "error", message: "m" }], verdict: "fail" }, 1, PIN_091, "the old contract's finding");
  unavailable({ ...ok, descriptor: null }, 0, PIN_091, "a pass without a descriptor");
  // a pin without source_tree_sha256 asks only the version
  assert.equal(read({ ...ok, tool: { version: "0.9.1", source_tree_sha256: "0".repeat(64) } }, 0, { version: "0.9.1" }).verdict, "pass");
});

test("readReport: a toml-1.0 finding (0.5.1) nulls descriptor.sha256, and that report still reads — a PASSING report never may", () => {
  const ok = { schema: "astra.gi-probe/1", tool: { ...TOOL }, subcommand: "validate-descriptor", verdict: "pass", input: {}, spec: {}, descriptor: { sha256: "a".repeat(64), codes: {}, mods_loaders: null }, negative_folders: [], notices: [], findings: [] };
  const read = (r, code = 0, pin = PIN_091) => readReport("validate-descriptor", { stdout: JSON.stringify(r), code }, pin);
  const refused = {
    ...ok,
    verdict: "fail",
    descriptor: { sha256: null, codes: {}, mods_loaders: null },
    findings: [{ code: "descriptor-invalid", step: 1, field: "", detail: "not TOML 1.0 (line 2): …", params: { reason: "toml-1.0" } }],
  };
  // descriptor.sha256: null, descriptor non-null, verdict fail: readable, carries the finding
  const r = read(refused, 1);
  assert.equal(r.descriptor.sha256, null);
  assert.equal(r.findings[0].params.reason, "toml-1.0");
  // the same shape with verdict "pass" is never legitimate (toml-1.0 is always a finding) and is
  // read as unreadable, not silently accepted with a null digest
  assert.throws(() => read({ ...refused, verdict: "pass", findings: [] }, 0), (e) => e instanceof ProbeUnavailable);
});

test("ingest's generic mapping (lib/ingest.mjs) never keys off a specific gi-probe code: mods-invalid (0.5.1) reads and refuses the same as any other finding", () => {
  // the interface layer alone: a report carrying mods-invalid is readable
  // (readReport does not reject or special-case it) and keeps the finding
  const ok = { schema: "astra.gi-probe/1", tool: { ...TOOL }, subcommand: "check", verdict: "fail", input: { kind: "zip", sha256: "a".repeat(64), provenance: "community" }, integration: null, descriptor: { sha256: "a".repeat(64), codes: {}, mods_loaders: [] }, loaders: null, steps: [], notices: [], findings: [{ code: "mods-invalid", step: 1, field: "integration.engine.mods.loader[0].id", detail: "mods (spec §7.9): ingest refuses the descriptor", params: { reason: "code-undeclared" } }] };
  const r = readReport("check", { stdout: JSON.stringify(ok), code: 1 }, PIN_091);
  assert.equal(r.findings[0].code, "mods-invalid");
});

test("a 0.7.0 knowledge link-invalid finding (link-v1 stage 2) reads, keeps its params and refuses like any other code", () => {
  const knowledge = (reason, extra = {}) => ({ code: "link-invalid", step: 3, field: "integration.link.knowledge", detail: `[integration.link].knowledge: ${reason}`, params: { field: "integration.link.knowledge", reason, path: "astra/knowledge/big.md", ...extra } });
  const failing = { schema: "astra.gi-probe/1", tool: { ...TOOL }, subcommand: "check", verdict: "fail", input: { kind: "zip", sha256: "a".repeat(64), provenance: "community" }, integration: { id: "a.b", version: "1.0.0" }, descriptor: null, loaders: { files: [] }, link: { digest: "b".repeat(64), files: 0, schemas_validated: false, why: "w" }, steps: [], notices: [], findings: [knowledge("too-large", { limit: "262144", bytes: "300000" }), knowledge("not-in-zip")] };
  const r = readReport("check", { stdout: JSON.stringify(failing), code: 1 }, PIN_091);
  assert.deepEqual(r.findings.map((f) => f.params.reason), ["too-large", "not-in-zip"]);
  assert.equal(r.findings[0].params.limit, "262144");
  // a refusal is a finding the exit code and verdict agree on, never a pass
  assert.throws(() => readReport("check", { stdout: JSON.stringify({ ...failing, verdict: "pass" }), code: 0 }, PIN_091), (e) => e instanceof ProbeUnavailable);
});

test("a passing 0.7.0 check report whose link section carries the digest and the knowledge-era keys reads without ProbeUnavailable", () => {
  const pass = { schema: "astra.gi-probe/1", tool: { ...TOOL }, subcommand: "check", verdict: "pass", input: { kind: "zip", sha256: "a".repeat(64), provenance: "community" }, integration: { id: "a.b", version: "1.0.0" }, descriptor: null, loaders: { files: [] }, link: { digest: "b".repeat(64), files: 2, schemas_validated: false, why: "w", knowledge: { folder: "astra/knowledge", files: 3, bytes: 1200 }, some_future_key: [1] }, steps: [], notices: [], findings: [] };
  assert.equal(readReport("check", { stdout: JSON.stringify(pass), code: 0 }, PIN_091).verdict, "pass");
  // still failing closed on a malformed report
  assert.throws(() => readReport("check", { stdout: JSON.stringify({ ...pass, loaders: null }), code: 0 }, PIN_091), (e) => e instanceof ProbeUnavailable);
});

test("a 0.9.1 check report rows a ${game_root} game file beside the ${game} ones: it reads, and gameFilesOf lists it as ${game_root}/<rel>", () => {
  // check.rs l.616-625 at v0.9.1: one row per game file, in the manifest's order, `dest` as package.rs placed_files spells it
  const rows = [
    { dest: "${game}/winmm.dll", sha256: "c".repeat(64), class: "other", allowlisted_as: null },
    { dest: "${game_root}/red4ext/RED4ext.dll", sha256: "d".repeat(64), class: "none", allowlisted_as: null },
  ];
  const pass = { schema: "astra.gi-probe/1", tool: { ...TOOL }, subcommand: "check", verdict: "pass", input: { kind: "zip", sha256: "a".repeat(64), provenance: "first-party" }, integration: { id: "a.b", version: "1.0.0" }, descriptor: null, loaders: { files: rows }, link: null, steps: [], notices: [], findings: [] };
  assert.deepEqual(readReport("check", { stdout: JSON.stringify(pass), code: 0 }, PIN_091).loaders.files, rows);
  // the catalogue's own reading: below ${game} the path is <rel> as ever, below the install folder ${game_root}/<rel>
  const rules = [{ from: "game/winmm.dll", to: "${game}/winmm.dll" }, { from: "game/red4ext/RED4ext.dll", to: "${game_root}/red4ext/RED4ext.dll" }];
  const files = { "game/winmm.dll": "c".repeat(64), "game/red4ext/RED4ext.dll": "d".repeat(64) };
  assert.deepEqual(gameFilesOf({ game_files: rules }, files, rows), {
    gameFiles: [
      { path: "winmm.dll", sha256: "c".repeat(64), loader: "other" },
      { path: "${game_root}/red4ext/RED4ext.dll", sha256: "d".repeat(64), loader: "none" },
    ],
    problems: [],
  });
  // the two folders are not one: a row for the other folder disagrees, either way round
  assert.equal(gameFilesOf({ game_files: rules }, files, [rows[0], { ...rows[1], dest: "${game}/red4ext/RED4ext.dll" }]).problems.length, 1);
  assert.equal(gameFilesOf({ game_files: [{ ...rules[0], to: "${game_root}/winmm.dll" }] }, files, [rows[0]]).problems.length, 1);
});

test("a [[game_files]] destination below neither ${game} nor ${game_root} is still a problem, even with a gi-probe row that agrees", () => {
  const files = { "game/winmm.dll": "c".repeat(64) };
  for (const to of ["${profile}/winmm.dll", "${GAME_ROOT}/winmm.dll", "${game_rootx}/winmm.dll", "winmm.dll"]) {
    const g = gameFilesOf({ game_files: [{ from: "game/winmm.dll", to }] }, files, [{ dest: to, sha256: "c".repeat(64), class: "other", allowlisted_as: null }]);
    assert.ok(g.problems.some((p) => p.includes(JSON.stringify(to))), `${to}: ${JSON.stringify(g.problems)}`);
  }
});

test("binaryProbe fails closed before it runs anything: no pin, no binary", async () => {
  await assert.rejects(binaryProbe({ env: { GI_PROBE: FAKE_GI_PROBE }, pin: { version: null } }).run("check", ["check", "z"]), ProbeUnavailable);
  await assert.rejects(binaryProbe({ env: { PATH: "", GI_PROBE: "" }, pin: PIN_091 }).run("check", ["check", "z"]), ProbeUnavailable);
  await assert.rejects(binaryProbe({ env: { GI_PROBE: path.join(tmpdir(), "nothing-here") }, pin: PIN_091 }).run("check", ["check", "z"]), ProbeUnavailable);
});

test("Link v1's consent members come from the table: talk, speaks (any event), low_tools (tools with danger = low)", () => {
  const golden = path.join(ROOT, "lib/vendor/astraplugins/testdata/games/manifests/valid/link-danger-speaks-talk.toml");
  const { manifest } = readTomlFile(golden);
  const names = ["astra/context.json", "astra/events/goal_reached.json", "astra/events/player_died.json"];
  for (const t of ["come_here", "map_pin_add", "drop_item"]) names.push(`astra/tools/${t}.json`, `astra/tools/${t}.result.json`);
  const files = Object.fromEntries(names.map((n, i) => [n, String(i % 10).repeat(64)]));
  const l = linkOf(manifest, files);
  assert.deepEqual(l.problems, []);
  // two of three tools are danger = "low"; drop_item is "high"; goal_reached speaks
  assert.deepEqual({ context: l.link.context, talk: l.link.talk, speaks: l.link.speaks, low_tools: l.link.low_tools }, { context: true, talk: true, speaks: true, low_tools: 2 });
  assert.equal(Object.keys(l.schemaDigests).length, names.length, "every named schema, context and results included");
  // and with no context, no talk, no speaking event and no low tool, they read false, false, false, 0
  const bare = { integration: { link: { shares_other_players: false, tools: [{ name: "x", description: "x", params: "p.json", result: "r.json", danger: "high" }], events: [{ name: "player_died", data: "e.json" }] } } };
  assert.deepEqual(linkOf(bare, { "p.json": "a".repeat(64), "r.json": "b".repeat(64), "e.json": "c".repeat(64) }).link,
    { context: false, shares_other_players: false, skill_digest: null, digest: linkOf(bare, {}).link.digest, talk: false, speaks: false, low_tools: 0, game_tools: 0, knowledge_digest: null, knowledge_licence: null });
  // danger = "game" is counted on its own, apart from "low" (a consent sheet said "0 game actions" for a GI with them)
  const game = readTomlFile(path.join(ROOT, "lib/vendor/astraplugins/testdata/games/manifests/valid/link-danger-game.toml")).manifest;
  const gl = linkOf(game, Object.fromEntries(JSON.stringify(game.integration.link).match(/[\w./-]+\.json/g).map((n) => [n, "a".repeat(64)])));
  assert.deepEqual({ low: gl.link.low_tools, game: gl.link.game_tools }, { low: 2, game: 2 }, JSON.stringify(gl.problems));
});

test("what gi-probe does not report comes from the catalogue's own reading (independent of link.digest, 0.5.1+): schema_digests, game files", () => {
  const golden = path.join(ROOT, "lib/vendor/astraplugins/testdata/games/manifests/valid/game-specific-link.toml");
  const { manifest } = readTomlFile(golden);
  const files = {
    "astra/SKILL.md": "1".repeat(64), "astra/tools/drop_item.json": "2".repeat(64),
    "astra/triggers/boss_spawned.json": "3".repeat(64), "astra/events/player_died.json": "4".repeat(64), "winhttp.dll": "5".repeat(64),
    "astra/context.json": "6".repeat(64), "astra/tools/drop_item.result.json": "7".repeat(64),
  };
  const l = linkOf(manifest, files);
  assert.deepEqual(l.problems, []);
  // manifest.md §2.6.1: digest is SHA-256(JCS([integration.link] as parsed)); vectors.json's "game-specific-link" vector pins this exact value
  // Link v1 (games-index-v1.md §2.1): `context` is true because the table NAMES a context schema; talk,
  // speaks and low_tools are written even when false/0.
  assert.deepEqual(l.link, { context: true, shares_other_players: false, skill_digest: "1".repeat(64), digest: "6163886130696822d12248f4f7342e427b72d7808daab8ebc8cec050e4f77a2b", talk: false, speaks: false, low_tools: 0, game_tools: 0, knowledge_digest: null, knowledge_licence: null });
  // ... and the context and result schemas are named schemas, so their bytes are in schema_digests
  assert.deepEqual(l.schemaDigests, {
    "astra/context.json": "6".repeat(64), "astra/tools/drop_item.json": "2".repeat(64), "astra/tools/drop_item.result.json": "7".repeat(64),
    "astra/triggers/boss_spawned.json": "3".repeat(64), "astra/events/player_died.json": "4".repeat(64),
  });
  // a named result schema missing from the zip is a problem, as a missing params schema is
  const { "astra/tools/drop_item.result.json": _r, ...noResult } = files;
  assert.ok(linkOf(manifest, noResult).problems.some((p) => p.includes("tool result")), JSON.stringify(linkOf(manifest, noResult).problems));
  const { "astra/SKILL.md": _, ...noSkill } = files;
  assert.equal(linkOf(manifest, noSkill).problems.length, 1);
  // check.rs l.539-544's row for the golden's one game file, against the catalogue's digest
  const row = { dest: "${game}/winhttp.dll", sha256: "5".repeat(64), class: "allowlisted", allowlisted_as: "doorstop-winhttp" };
  assert.deepEqual(gameFilesOf(manifest, files, [row]), { gameFiles: [{ path: "winhttp.dll", sha256: "5".repeat(64), loader: "allowlisted" }], problems: [] });
  assert.equal(gameFilesOf(manifest, files, []).problems.length, 1, "a game file gi-probe did not class");
  assert.equal(gameFilesOf(manifest, files, [{ ...row, sha256: "6".repeat(64) }]).problems.length, 1, "another digest");
  assert.equal(gameFilesOf(manifest, files, [{ ...row, dest: "${game}/version.dll" }]).problems.length, 1, "another destination");
});

// Re-reads main.rs at the tag the frozen list names, when a launcher checkout
// is at hand (ASTRA_GAME_LAUNCHER_REPO): `git show` only, nothing built or run.
test(`the frozen list is main.rs at ${TAG}`, { skip: process.env.ASTRA_GAME_LAUNCHER_REPO ? false : "set ASTRA_GAME_LAUNCHER_REPO to a clone of astra-game-launcher" }, () => {
  const src = execFileSync("git", ["-C", process.env.ASTRA_GAME_LAUNCHER_REPO, "show", `${TAG}:src/bin/gi-probe/main.rs`]).toString("utf8");
  const body = src.slice(src.indexOf("fn run(argv"), src.indexOf("fn main()"));
  const found = {};
  for (const m of body.matchAll(/"([a-z-]+)" => \{\s*let a = Args::parse\(\s*rest,\s*&\[([^\]]*)\],\s*&\[([^\]]*)\],?\s*\)\?;/g)) {
    const names = (s) => [...s.matchAll(/"([^"]+)"/g)].map((x) => x[1]);
    found[m[1]] = { options: names(m[2]), flags: names(m[3]) };
  }
  assert.deepEqual(found, Object.fromEntries(Object.entries(ACCEPTS).map(([k, v]) => [k, { options: [...v.options], flags: [...v.flags] }])));
});
