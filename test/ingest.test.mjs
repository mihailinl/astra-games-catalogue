// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Minice — https://minice.ai
//
// Ingest against the staging fixtures (A§11 S1b): the good release becomes
// an unsigned candidate; every certificate field of A§4.1 refuses; a
// transferred repository is held; engine-code-taken refuses; and a missing
// gi-probe never lets a release through.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { acceptCandidate, acceptHeldCandidate } from "../lib/accept.mjs";
import { bindingTokenSha256, ingestRelease, parseRequest } from "../lib/ingest.mjs";
import { descriptorDigest } from "../lib/model.mjs";
import { binaryProbe } from "../lib/probe.mjs";
import { firstPartyContentRights } from "../lib/provenance.mjs";
import { firstPartyRightsGate } from "../lib/rights.mjs";
import { folderPartDigest, loadReserved, readTomlFile } from "../lib/schemas.mjs";
import { MAX_PARTS, projectCandidate } from "../lib/service.mjs";
import { emptyModeration, loadPolicy } from "../lib/state.mjs";
import { makeCatalogue, T0 } from "./catalogue.mjs";
import { PIN_091, ROOT, fakeGh, fakeGithub, fakeProbe, fakeSteam, fixture, fixtureText, makeGlb, makeZip, makeZipBytes, seedLoaders, sha256, tmpdir } from "./helpers.mjs";

const reserved = loadReserved();
const firstParty = JSON.parse(fs.readFileSync(path.join(ROOT, "first-party.json"), "utf8"));
const loaders = seedLoaders();
const BINDING = { account: "astra-staging-author", repo_id: 900000001, repo_owner_id: 800000001, binding_token: "stagingBindingToken_0123456789abcdef" };
const TOKEN = "stagingBindingToken_0123456789abcdef";
const REQUEST = { lease_id: "lease-1", repo_id: 900000001, tag: "v1.0.0", binding_token_sha256: bindingTokenSha256(TOKEN), confirmed: [] };

function emptyState(extra = {}) {
  return { entries: [], bindings: {}, engineCodes: {}, moderation: emptyModeration(), withdrawn: { rows: [], held: [] }, holds: [], health: {}, floors: {}, ...extra };
}

function stagingZip(manifestText = fixtureText("astra-gi.toml")) {
  return makeZip({ "astra-gi.toml": manifestText, "BepInEx/plugins/Staging.dll": "not really a dll" });
}

async function run({ zip = stagingZip(), state = emptyState(), certificate = {}, gh = null, probe = null, github = null, request = REQUEST, policy = { firstParty, loaders } } = {}) {
  return ingestRelease({
    request,
    policy,
    state,
    reserved,
    deps: {
      github: github ?? fakeGithub({ zip }),
      gh: gh ?? fakeGh({ sha: sha256(zip), certificate }),
      probe: probe ?? fakeProbe(),
      steam: fakeSteam(),
      workdir: tmpdir(),
      now: () => 1793448000,
    },
  });
}

const codes = (c) => c.findings.map((f) => f.code);

test("the staging C# GI becomes an unsigned candidate entry", async () => {
  const zip = stagingZip();
  const c = await run({ zip });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(c.entry.id, "astra-staging-author/staging-csharp-gi");
  assert.equal(c.entry.kind, "integration");
  assert.equal(c.entry.source.sha256, sha256(zip));
  assert.equal(c.entry.source.commit, "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00", "the PEELED commit, not the tag object");
  assert.equal(c.entry.source.workflow_path, ".github/workflows/gi-release.yml");
  assert.equal(c.entry.source.event, "push");
  assert.deepEqual(c.entry.publisher, { account: "astra-staging-author", repo_id: 900000001, repo_owner_id: 800000001 });
  assert.equal(c.entry.review, "unchecked");
  assert.equal(c.meta.status, "listed");
  assert.ok(!("signatures" in c) && !("signed" in c), "ingest output is unsigned");
});

test("gh is asked about the downloaded bytes, by the repository's current name, as an argument array", async () => {
  const zip = stagingZip();
  const gh = fakeGh({ sha: sha256(zip) });
  await run({ zip, gh });
  assert.equal(gh.calls.length, 1);
  const args = gh.calls[0];
  assert.deepEqual([args[0], args[1], args[3], args[4], args[5], args[6]], ["attestation", "verify", "--repo", "astra-staging-author/staging-csharp-gi", "--format", "json"]);
});

for (const [name, v] of Object.entries(fixture("refusals.json")).filter(([k]) => !k.startsWith("$"))) {
  test(`A§11 S1b: ${name} is refused (${v.expect})`, async () => {
    const c = await run({ certificate: v.certificate });
    assert.equal(c.verdict, "refuse", JSON.stringify(c.findings));
    assert.ok(codes(c).includes(v.expect), `${v.expect} not in ${codes(c)}`);
    assert.equal(c.entry, undefined);
  });
}

test("A§11 S1b: a transferred repository is held, never listed and never refused", async () => {
  const t = fixture("transferred.json");
  const repo = { ...fixture("repo.json"), owner: t.owner, full_name: t.full_name };
  const zip = stagingZip();
  const c = await run({
    zip,
    state: emptyState({ bindings: { 900000001: BINDING } }),
    github: fakeGithub({ zip, repo }),
    gh: fakeGh({ sha: sha256(zip), certificate: t.certificate }),
  });
  assert.equal(c.verdict, "hold", JSON.stringify(c.findings));
  assert.ok(codes(c).includes("R_IDENTITY_CHANGED"));
  assert.ok(!codes(c).some((x) => x.startsWith("E_")), JSON.stringify(c.findings));
  assert.equal(c.entry.publisher.repo_owner_id, 800000001, "the entry keeps the BOUND identity until a person decides");
  assert.equal(c.entry.source.repo_owner_id, 800000002);
});

test("a binding line naming another account is held as R_BINDING_CHANGED", async () => {
  const zip = stagingZip();
  const other = "anotherAccountsToken_abcdef0123";
  const c = await run({
    zip,
    state: emptyState({ bindings: { 900000001: BINDING } }),
    github: fakeGithub({ zip, ownerFile: `astra-binding: ${other}\n` }),
    request: { ...REQUEST, binding_token_sha256: bindingTokenSha256(other) },
  });
  assert.equal(c.verdict, "hold", JSON.stringify(c.findings));
  assert.ok(codes(c).includes("R_BINDING_CHANGED"));
  assert.equal(c.meta.claimant.binding_token, other, "a person's M_RELEASE_HOLD rebinds to the line at this tag");
  assert.equal(c.meta.claimant.account, "astra-staging-author", "the claimant is the repository owner's GitHub login");
});

test("an unbound repository is refused, and a first release needs the site's binding", async () => {
  const zip = stagingZip();
  const a = await run({ zip, github: fakeGithub({ zip, ownerFile: null }) });
  assert.ok(codes(a).includes("E_UNBOUND"));
  const b = await run({ zip, request: { lease_id: "lease-1", repo_id: 900000001, tag: "v1.0.0" } });
  assert.ok(codes(b).includes("E_UNBOUND"));
});

test("a community prerelease is refused (stable releases only)", async () => {
  const zip = stagingZip();
  const release = { ...fixture("release.json"), prerelease: true };
  const c = await run({ zip, github: fakeGithub({ zip, release }) });
  assert.ok(codes(c).includes("E_PRERELEASE"));
});

test("a release carrying only astra-gi-<suffix>.zip is E_ASSET_MISSING, and the message says one GI per release", async () => {
  const zip = stagingZip();
  const release = structuredClone(fixture("release.json"));
  release.assets = release.assets.map((a) => ({ ...a, name: a.name === "astra-gi.zip" ? "astra-gi-ds1.zip" : a.name }));
  release.assets.push({ ...release.assets[0], name: "astra-gi-ds2.zip" });
  const c = await run({ zip, github: fakeGithub({ zip, release }) });
  const f = c.findings.find((x) => x.code === "E_ASSET_MISSING");
  assert.ok(f, JSON.stringify(c.findings));
  assert.match(f.message, /astra-gi-ds1\.zip, astra-gi-ds2\.zip/);
  assert.match(f.message, /one game integration per release/);
  const plain = structuredClone(fixture("release.json"));
  plain.assets = plain.assets.filter((a) => a.name !== "astra-gi.zip");
  const d = await run({ zip, github: fakeGithub({ zip, release: plain }) });
  const g = d.findings.find((x) => x.code === "E_ASSET_MISSING");
  assert.ok(g && !/one game integration per release/.test(g.message), JSON.stringify(d.findings));
});

test("an asset whose bytes are not GitHub's digest is refused", async () => {
  const zip = stagingZip();
  const release = structuredClone(fixture("release.json"));
  release.assets[0].digest = `sha256:${"0".repeat(64)}`;
  const c = await run({ zip, github: fakeGithub({ zip, release }) });
  assert.ok(codes(c).includes("E_ASSET_DIGEST_MISMATCH"));
});

test("no attestation is E_ATTESTATION_MISSING; Sigstore unreachable is a wait, not a refusal", async () => {
  const missing = await run({ gh: fakeGh({ sha: "x", fail: { stderr: "HTTP 404: Not Found (https://api.github.com/…/attestations/sha256:…)" } }) });
  assert.ok(codes(missing).includes("E_ATTESTATION_MISSING"));
  assert.equal(missing.verdict, "refuse");
  const down = await run({ gh: fakeGh({ sha: "x", fail: { stderr: "failed to fetch trusted root: dial tcp: i/o timeout" } }) });
  assert.ok(codes(down).includes("W_ATTESTATION_UNCHECKED"), JSON.stringify(down.findings));
  assert.equal(down.verdict, "wait");
});

test("a release event is accepted (A§4.1), and recorded as such", async () => {
  const c = await run({ certificate: { buildTrigger: "release" } });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(c.entry.source.event, "release");
});

test("an attestation for other bytes is refused", async () => {
  const c = await run({ gh: fakeGh({ sha: "f".repeat(64) }) });
  assert.ok(codes(c).includes("E_ATTESTATION_SUBJECT_MISMATCH"));
});

test("gi-probe absent: production fails closed with W_PROBE_UNAVAILABLE", async () => {
  for (const probe of [binaryProbe({ env: { PATH: "", GI_PROBE: "" }, pin: PIN_091 }), binaryProbe({ env: { PATH: "", GI_PROBE: "" }, pin: { version: null } })]) {
    const c = await run({ probe });
    assert.equal(c.verdict, "wait");
    assert.ok(codes(c).includes("W_PROBE_UNAVAILABLE"));
    assert.equal(c.entry, undefined);
  }
});

// The fake answers in gi-probe 0.9.1's own spelling: a finding is {code,
// step, field?, detail, params?} (main.rs l.116-126; codes as check.rs and
// tests/gi_probe.rs l.3546-3553 raise them), and a refusal is verdict fail,
// exit 1.
test("a gi-probe check finding refuses E_PROBE, in gi-probe's own code and words", async () => {
  const c = await run({ probe: fakeProbe({ check: { findings: [{ code: "loader-undeclared", step: 2, field: "game_files", detail: "winhttp.dll is placed and [integration.loader] does not declare it", params: { file: "winhttp.dll" } }] } }) });
  assert.equal(c.verdict, "refuse");
  const f = c.findings.find((x) => x.code === "E_PROBE");
  assert.ok(f, JSON.stringify(c.findings));
  assert.equal(f.probe_code, "loader-undeclared");
  assert.match(f.message, /^gi-probe check loader-undeclared \(game_files\): winhttp\.dll is placed/);
});

test("a gi-probe mods-invalid finding (0.5.1: spec §7.9, a descriptor's own mods table) refuses E_PROBE the same as any other code — the mapping never keys off a specific gi-probe code, so a new one is never silently dropped", async () => {
  const c = await run({ probe: fakeProbe({ check: { findings: [{ code: "mods-invalid", step: 1, field: "integration.engine.mods.loader[0].id", detail: "mods (spec §7.9): ingest refuses the descriptor; a client drops only its mods and detects with it as without", params: { reason: "code-undeclared" } }] } }) });
  assert.equal(c.verdict, "refuse");
  const f = c.findings.find((x) => x.code === "E_PROBE");
  assert.ok(f, JSON.stringify(c.findings));
  assert.equal(f.probe_code, "mods-invalid");
  assert.match(f.message, /^gi-probe check mods-invalid \(integration\.engine\.mods\.loader\[0\]\.id\): mods/);
});

test("a gi-probe link-invalid finding on [integration.link].knowledge (0.7.0) refuses E_PROBE the same as any other code", async () => {
  const c = await run({ probe: fakeProbe({ check: { findings: [{ code: "link-invalid", step: 3, field: "integration.link.knowledge", detail: "[integration.link].knowledge: not-markdown", params: { field: "integration.link.knowledge", reason: "not-markdown", path: "astra/knowledge/a.txt" } }] } }) });
  assert.equal(c.verdict, "refuse");
  const f = c.findings.find((x) => x.code === "E_PROBE");
  assert.ok(f, JSON.stringify(c.findings));
  assert.equal(f.probe_code, "link-invalid");
  assert.match(f.message, /^gi-probe check link-invalid \(integration\.link\.knowledge\)/);
});

test("gi-probe reading another id, version or descriptor than the catalogue refuses E_PROBE_DISAGREES", async () => {
  const a = await run({ probe: fakeProbe({ check: { integration: { id: "someone.else", name: "x", version: "1.0.0", repo: null, engine: null, sdk: null } } }) });
  assert.ok(codes(a).includes("E_PROBE_DISAGREES"), JSON.stringify(a.findings));
  const b = await run({ probe: fakeProbe({ check: { integration: { id: "astra-staging-author.staging-csharp-gi", name: "x", version: "1.0.1", repo: null, engine: null, sdk: null } } }) });
  assert.ok(codes(b).includes("E_PROBE_DISAGREES"));
  const c = await run({ probe: fakeProbe({ check: { descriptor_sha256: "e".repeat(64) } }) });
  assert.ok(codes(c).includes("E_PROBE_DISAGREES"), "a descriptor the catalogue does not see");
});

test("a report the catalogue cannot read as gi-probe 0.9.1's is W_PROBE_UNAVAILABLE, never accept and never a refusal", async () => {
  const cases = {
    "stdout that is not JSON": { check: { stdout: "Segmentation fault\n", exit: 0 } },
    "another schema": { check: { patch: { schema: "astra.gi-probe/2" } } },
    "another tool.version": { tool: { version: "0.5.2" } },
    "another source tree": { tool: { source_tree_sha256: "0".repeat(64) } },
    "another subcommand's report": { check: { patch: { subcommand: "compat" } } },
    "a pass with findings": { check: { findings: [{ code: "zip-traversal", step: 1, detail: "../evil" }], exit: 0 } },
    "a fail without findings": { check: { patch: { verdict: "fail" }, exit: 1 } },
    "the old contract's finding shape": { check: { findings: [{ code: "zip-traversal", level: "error", message: "../evil" }] } },
    "exit 2, nothing concluded": { check: { patch: { error: { code: "io", detail: "x: no such file" } }, exit: 2 } },
    "a report of other bytes": { check: { patch: { input: { file: "x", kind: "zip", sha256: "a".repeat(64), provenance: "community", foundation: null, previous: null, loaders: null } } } },
    "a passing check with no integration": { check: { integration: null } },
  };
  for (const [what, scenario] of Object.entries(cases)) {
    const c = await run({ probe: fakeProbe(scenario) });
    assert.equal(c.verdict, "wait", `${what}: ${JSON.stringify(c.findings)}`);
    assert.ok(codes(c).includes("W_PROBE_UNAVAILABLE"), what);
    assert.ok(!codes(c).includes("E_PROBE"), what);
    assert.equal(c.entry, undefined, what);
  }
});

test("the entry's game files, Link summary and schema digests come from the catalogue's own reading of the zip", async () => {
  const proxy = "MZ a Doorstop build, off by default";
  const text = fixtureText("astra-gi.toml") + [
    "",
    "[integration.loader]",
    'proxies = ["winhttp.dll"]',
    "",
    "[[game_files]]",
    'from = "game/winhttp.dll"',
    'to = "${game}/winhttp.dll"',
    "",
  ].join("\n");
  const zip = makeZip({ "astra-gi.toml": text, "BepInEx/plugins/Staging.dll": "not really a dll", "game/winhttp.dll": proxy });
  const c = await run({ zip });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.deepEqual(c.entry.changes.game_files, [{ path: "winhttp.dll", sha256: sha256(Buffer.from(proxy)), loader: "other" }]);
  assert.ok(codes(c).includes("F_LOADER_OTHER"));
  assert.equal(c.meta.files["game/winhttp.dll"], sha256(Buffer.from(proxy)));
  assert.equal(c.meta.files["astra-gi.toml"], sha256(Buffer.from(text)));
  assert.deepEqual(c.meta.probe.ran, ["check"]);
  assert.ok(c.meta.probe.notices.includes("check:loader-other"));
  // gi-probe classing another file than the manifest places refuses
  const other = await run({ zip, probe: fakeProbe({ check: { loaders_files: [{ dest: "${game}/winhttp.dll", sha256: "b".repeat(64), class: "allowlisted", allowlisted_as: "doorstop-winhttp" }] } }) });
  assert.ok(codes(other).includes("E_PROBE_DISAGREES"), JSON.stringify(other.findings));
});

test("${game_root} game files (launcher 0.9.0; gi-probe 0.9.1 rows them in loaders.files) are listed as ${game_root}/<rel>, beside a ${game} one listed as before", async () => {
  const proxy = "MZ a loader beside the program";
  const plugin = "MZ a plugin below the install folder";
  const text = fixtureText("astra-gi.toml") + [
    "",
    "[integration.loader]",
    'proxies = ["winhttp.dll"]',
    "",
    "[[game_files]]",
    'from = "game/winhttp.dll"',
    'to = "${game}/winhttp.dll"',
    "",
    "[[game_files]]",
    'from = "game/notes.txt"',
    'to = "${game_root}/notes.txt"',
    "",
    "[[game_files]]",
    'from = "game/plugin.dll"',
    'to = "${game_root}/astra-staging-author.staging-csharp-gi/Plugin.dll"',
    "",
  ].join("\n");
  const zip = makeZip({ "astra-gi.toml": text, "BepInEx/plugins/Staging.dll": "not really a dll", "game/winhttp.dll": proxy, "game/notes.txt": "beside the install folder", "game/plugin.dll": plugin });
  const c = await run({ zip });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.deepEqual(c.entry.changes.game_files, [
    { path: "winhttp.dll", sha256: sha256(Buffer.from(proxy)), loader: "other" },
    { path: "${game_root}/notes.txt", sha256: sha256(Buffer.from("beside the install folder")), loader: "none" },
    { path: "${game_root}/astra-staging-author.staging-csharp-gi/Plugin.dll", sha256: sha256(Buffer.from(plugin)), loader: "none" },
  ]);
  assert.ok(codes(c).includes("F_LOADER_OTHER"));
  assert.ok(!codes(c).includes("E_PROBE_DISAGREES"), JSON.stringify(c.findings));
});

test("a [[game_files]] destination below neither ${game} nor ${game_root} is still refused E_PROBE_DISAGREES, even when gi-probe rows it", async () => {
  const text = fixtureText("astra-gi.toml") + ["", "[[game_files]]", 'from = "game/notes.txt"', 'to = "${profile}/notes.txt"', ""].join("\n");
  const zip = makeZip({ "astra-gi.toml": text, "BepInEx/plugins/Staging.dll": "not really a dll", "game/notes.txt": "in the profile" });
  const c = await run({ zip });
  assert.equal(c.verdict, "refuse", JSON.stringify(c.findings));
  assert.ok(c.findings.some((f) => f.code === "E_PROBE_DISAGREES" && f.message.includes("${profile}/notes.txt")), JSON.stringify(c.findings));
  assert.equal(c.entry, undefined);
});

test("[integration.link] gets a digest (manifest.md §2.6.1), and gi-probe check's own link.digest (0.5.1+) must agree with it", async () => {
  const text = fixtureText("astra-gi.toml") + ["", "[integration.link]", "shares_other_players = false", "talk = true", ""].join("\n");
  const zip = stagingZip(text);
  // the default fake gi-probe 0.9.1 (as 0.5.1 and 0.7.0 did) computes link.digest itself
  // (fixtures/gi-probe/fake-gi-probe.mjs), the same way lib/model.mjs's linkOf
  // does: this run already proves the two agree (verdict is accept, not a
  // refusal), with no scenario patch needed.
  const c = await run({ zip });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(typeof c.entry.link.digest, "string");
  assert.match(c.entry.link.digest, /^[0-9a-f]{64}$/);
  // a disagreeing link.digest (a build with a bug, or another parser) refuses E_PROBE_DISAGREES
  const disagreeing = await run({ zip, probe: fakeProbe({ check: { patch: { link: { digest: "f".repeat(64) } } } }) });
  assert.ok(codes(disagreeing).includes("E_PROBE_DISAGREES"), JSON.stringify(disagreeing.findings));
  // a probe reporting no digest at all (0.5.0's shape) is read as before: no comparison, still accept
  const noDigest = await run({ zip, probe: fakeProbe({ check: { patch: { link: { digest: undefined } } } }) });
  assert.equal(noDigest.verdict, "accept", JSON.stringify(noDigest.findings));
});

test("a GI with a knowledge folder gets knowledge_digest = the folder's part digest and its licence; one without reads null", async () => {
  const text = fixtureText("astra-gi.toml") + ["", "[integration.link]", "shares_other_players = false", 'knowledge = "astra/knowledge"', 'knowledge_licence = "CC-BY-SA-4.0"', ""].join("\n");
  const kb = { "astra/knowledge/a.md": "# A\nfirst", "astra/knowledge/sub/b.md": "# B\nsecond" };
  const c = await run({ zip: makeZip({ "astra-gi.toml": text, "BepInEx/plugins/Staging.dll": "not really a dll", ...kb }) });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  // part-digest-v1.md §2: [path below the folder, sha256] pairs by UTF-8 byte order, JCS, SHA-256
  const pairs = [["a.md", sha256(Buffer.from(kb["astra/knowledge/a.md"]))], ["sub/b.md", sha256(Buffer.from(kb["astra/knowledge/sub/b.md"]))]];
  assert.equal(c.entry.link.knowledge_digest, sha256(Buffer.from(JSON.stringify(pairs))));
  assert.equal(c.entry.link.knowledge_licence, "CC-BY-SA-4.0");
  assert.equal(c.entry.link.game_tools, 0);
  // a link table with no knowledge: both null, never absent
  const bare = await run({ zip: stagingZip(fixtureText("astra-gi.toml") + ["", "[integration.link]", "talk = true", ""].join("\n")) });
  assert.equal(bare.entry.link.knowledge_digest, null);
  assert.equal(bare.entry.link.knowledge_licence, null);
});

test("a VAC game and a game a moderator refused are refused; an online game is only flagged", async () => {
  const vac = fixtureText("astra-gi.toml").replace("steam_appid = 4000001", "steam_appid = 4000002");
  const a = await run({ zip: stagingZip(vac) });
  assert.ok(codes(a).includes("E_GAME_VAC"));
  const online = fixtureText("astra-gi.toml").replace("steam_appid = 4000001", "steam_appid = 4000003");
  const b = await run({ zip: stagingZip(online) });
  assert.equal(b.verdict, "accept", JSON.stringify(b.findings));
  assert.ok(b.flags.includes("F_ONLINE_GAME"));
  const moderation = { ...emptyModeration(), games: [{ store: "steam", id: 4000001, refuse: { reason: "the developer asked" } }] };
  const c = await run({ state: emptyState({ moderation }) });
  assert.ok(codes(c).includes("E_GAME_REFUSED"));
});

test("anti-cheat in the manifest is refused", async () => {
  const m = fixtureText("astra-gi.toml").replace('anti_cheat = "none"', 'anti_cheat = "easyanticheat"');
  const c = await run({ zip: stagingZip(m) });
  assert.ok(codes(c).includes("E_ANTI_CHEAT"));
});

test("a manifest that breaks the S schema is refused", async () => {
  const m = fixtureText("astra-gi.toml") + '\n[surprise]\nkey = "value"\n';
  const c = await run({ zip: stagingZip(m) });
  assert.ok(codes(c).includes("E_MANIFEST_INVALID"), JSON.stringify(c.findings));
});

test("the version must be the tag's", async () => {
  const m = fixtureText("astra-gi.toml").replace('version = "1.0.0"', 'version = "1.0.1"');
  const c = await run({ zip: stagingZip(m), version: "1.0.1" });
  assert.ok(codes(c).includes("E_VERSION_TAG_MISMATCH"));
});

// A repository that holds several integrations releases each under its own
// prefixed tag (il2cpp-v0.8.1). The whole of ingest has to carry such a tag:
// the release lookup, the peel, the certificate's ref and the stored entry.
function prefixedRelease(tag) {
  const zip = stagingZip();
  const refs = structuredClone(fixture("refs.json"));
  refs.ref.ref = `refs/tags/${tag}`;
  const cert = fixture("attestation.json")[0].verificationResult.signature.certificate;
  return {
    zip,
    github: fakeGithub({ zip, release: { ...fixture("release.json"), tag_name: tag }, refs }),
    certificate: {
      buildSignerURI: cert.buildSignerURI.replace("refs/tags/v1.0.0", `refs/tags/${tag}`),
      sourceRepositoryRef: `refs/tags/${tag}`,
    },
    request: { ...REQUEST, tag },
  };
}

test("a prefixed release tag that names the version is listed under that tag", async () => {
  const c = await run(prefixedRelease("csharp-v1.0.0"));
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(c.entry.version, "1.0.0");
  assert.equal(c.entry.source.release_tag, "csharp-v1.0.0");
  assert.deepEqual(c.request, { lease_id: "lease-1", repo_id: 900000001, tag: "csharp-v1.0.0" });
});

for (const tag of ["csharp-1.0.0", "csharp-v1.0.1", "CSharp-v1.0.0", "csharp--v1.0.0", "v1.0.0-csharp"]) {
  test(`release tag ${tag} does not name version 1.0.0 and is refused`, async () => {
    const c = await run(prefixedRelease(tag));
    assert.deepEqual(codes(c).filter((x) => x.startsWith("E_")), ["E_VERSION_TAG_MISMATCH"], JSON.stringify(c.findings));
    assert.equal(c.verdict, "refuse");
  });
}

// ── content parts (manifest.md §2.7, merged plan §5.4) ──────────────────

const CONTENT_PNG = Buffer.from("89504e470d0a1a0a0000000000000000", "hex");

function withCoverArt() {
  return fixtureText("astra-gi.toml") + `
[[integration.content]]
path = "art/cover.png"
kind = "art"
title = "Cover art"
credit = "astra-staging-author"
licence = "CC0-1.0"
`;
}

test("a release with its content part present and declared carries content[] end to end", async () => {
  const zip = makeZipBytes({
    "astra-gi.toml": withCoverArt(),
    "BepInEx/plugins/Staging.dll": Buffer.from("not really a dll"),
    "art/cover.png": CONTENT_PNG,
  });
  const c = await run({ zip, request: { ...REQUEST, confirmed: [{ path: "art/cover.png", sha256: sha256(CONTENT_PNG), text_id: "market.rights.art", text_version: 1 }] } });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(c.entry.content.length, 1);
  assert.equal(c.entry.content[0].path, "art/cover.png");
  assert.equal(c.entry.content[0].kind, "art");
  assert.equal(c.entry.content[0].sha256.length, 64);
});

test("content: an undeclared file refuses the whole release (E_CONTENT_UNDECLARED)", async () => {
  const zip = makeZipBytes({
    "astra-gi.toml": fixtureText("astra-gi.toml"), // no [[integration.content]] at all
    "BepInEx/plugins/Staging.dll": Buffer.from("not really a dll"),
    "art/cover.png": CONTENT_PNG,
  });
  const c = await run({ zip });
  assert.equal(c.verdict, "refuse");
  assert.ok(codes(c).includes("E_CONTENT_UNDECLARED"), JSON.stringify(c.findings));
});

test("content: a declared path with no file refuses the whole release (E_CONTENT_MISSING)", async () => {
  const zip = makeZipBytes({
    "astra-gi.toml": withCoverArt(), // declares art/cover.png; the zip has no such file
    "BepInEx/plugins/Staging.dll": Buffer.from("not really a dll"),
  });
  const c = await run({ zip });
  assert.equal(c.verdict, "refuse");
  assert.ok(codes(c).includes("E_CONTENT_MISSING"), JSON.stringify(c.findings));
});

// ── contract 6.13.0 §4.6: a candidate carries at most 1024 parts[] ──────

function manifestWithParts(n) {
  let m = fixtureText("astra-gi.toml");
  for (let i = 0; i < n; i++) m += `\n[[integration.content]]\npath = "art/p${i}.png"\nkind = "art"\ntitle = "p${i}"\ncredit = "astra-staging-author"\nlicence = "CC0-1.0"\n`;
  return m;
}

function releaseWithParts(n) {
  const files = { "astra-gi.toml": manifestWithParts(n), "BepInEx/plugins/Staging.dll": Buffer.from("not really a dll") };
  for (let i = 0; i < n; i++) files[`art/p${i}.png`] = CONTENT_PNG;
  const confirmed = Array.from({ length: n }, (_, i) => ({ path: `art/p${i}.png`, sha256: sha256(CONTENT_PNG), text_id: "market.rights.art", text_version: 1 }));
  return { zip: makeZipBytes(files), confirmed };
}

test("content: exactly 1024 declared parts (the manifest schema's maxItems bound) is accepted and carries content[1024]", async () => {
  const { zip, confirmed } = releaseWithParts(MAX_PARTS);
  const c = await run({ zip, request: { ...REQUEST, confirmed } });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(c.entry.content.length, MAX_PARTS);
});

test("content: 1025 declared parts is refused E_MANIFEST_INVALID before any service call, and the games catalogue's own candidate projection still never carries more than MAX_PARTS", async () => {
  const { zip, confirmed } = releaseWithParts(MAX_PARTS + 1);
  const c = await run({ zip, request: { ...REQUEST, confirmed } });
  // The manifest schema (vendored from AstraPlugins, maxItems 1024 on
  // [[integration.content]]) refuses it: the candidate never reaches
  // "accept", never gets an entry, and nothing posts it to the service as
  // a listed release -- this IS the ingest-time refusal, decided locally,
  // before bin/service.mjs ever calls bot/games/ingest-results for it.
  assert.equal(c.verdict, "refuse", JSON.stringify(c.findings));
  assert.ok(codes(c).includes("E_MANIFEST_INVALID"), JSON.stringify(c.findings));
  assert.equal(c.entry, undefined);
  // checkContent still runs on a schema-invalid manifest (it is not gated
  // on the schema check), so the refused candidate's OWN parts[] is not
  // bounded by the schema at all: measured here at MAX_PARTS + 1.
  assert.equal(c.parts.length, MAX_PARTS + 1, "ingest's own candidate is not yet cut -- projectCandidate is what cuts it");
  // What bin/service.mjs's ingest-report job would actually post for this
  // refused release IS cut, by lib/service.mjs's independent MAX_PARTS cut
  // (see test/service.test.mjs): the wire body is never over the bound,
  // whatever ingest's own candidate carries.
  assert.equal(projectCandidate(c).parts.length, MAX_PARTS, "the posted body is cut at the bound rather than sent one past it");
});

// ── engine codes (merged §2.1) ──────────────────────────────────────────

function fooEngine() {
  const text = fixtureText("foo-engine.toml");
  const zip = makeZip({ "astra-gi.toml": text, "foo/runtime.dll": "x" });
  const file = path.join(tmpdir(), "foo.toml");
  fs.writeFileSync(file, text);
  const descriptor = readTomlFile(file).manifest.integration.engine;
  return { zip, descriptorSha: descriptorDigest(descriptor) };
}

test("a foundation that owns a new engine code passes, with its descriptor and digest", async () => {
  const { zip, descriptorSha } = fooEngine();
  const c = await run({ zip, manifestId: "astra-staging-author.foo-engine", version: "0.1.0", descriptorSha, github: fakeGithub({ zip, release: { ...fixture("release.json"), tag_name: "v0.1.0" } }), request: { ...REQUEST, tag: "v0.1.0" }, certificate: { sourceRepositoryRef: "refs/tags/v0.1.0" } });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(c.entry.kind, "foundation");
  assert.equal(c.entry.descriptor_sha256, descriptorSha);
  assert.deepEqual(c.entry.target, { exe: "*", engine: "foo-engine" });
});

test("engine-code-taken: another publisher's foundation may not claim an owned code", async () => {
  const { zip, descriptorSha } = fooEngine();
  const state = emptyState({ engineCodes: { "foo-engine": { account: "first-owner", repo_id: 900000077, repo_owner_id: 800000077 } } });
  const c = await run({ zip, state, manifestId: "astra-staging-author.foo-engine", version: "0.1.0", descriptorSha, github: fakeGithub({ zip, release: { ...fixture("release.json"), tag_name: "v0.1.0" } }), request: { ...REQUEST, tag: "v0.1.0" }, certificate: { sourceRepositoryRef: "refs/tags/v0.1.0" } });
  assert.equal(c.verdict, "refuse");
  assert.ok(codes(c).includes("E_ENGINE_CODE_TAKEN"), JSON.stringify(c.findings));
});

test("engine-code-taken folds look-alikes: fo0-engine cannot take foo-engine", async () => {
  const t2 = fixtureText("foo-engine.toml").replaceAll("foo-engine", "fo0-engine");
  const zip = makeZip({ "astra-gi.toml": t2, "foo/runtime.dll": "x" });
  const file = path.join(tmpdir(), "foo.toml");
  fs.writeFileSync(file, t2);
  const descriptorSha = descriptorDigest(readTomlFile(file).manifest.integration.engine);
  const state = emptyState({ engineCodes: { "foo-engine": { account: "first-owner", repo_id: 900000077, repo_owner_id: 800000077 } } });
  const c = await run({ zip, state, manifestId: "astra-staging-author.foo-engine", version: "0.1.0", descriptorSha, github: fakeGithub({ zip, release: { ...fixture("release.json"), tag_name: "v0.1.0" } }), request: { ...REQUEST, tag: "v0.1.0" }, certificate: { sourceRepositoryRef: "refs/tags/v0.1.0" } });
  assert.ok(codes(c).includes("E_ENGINE_CODE_TAKEN"), JSON.stringify(c.findings));
});

test("engine-code-reserved: a built-in code is refused", async () => {
  const t = fixtureText("foo-engine.toml").replaceAll("foo-engine", "unity-mono");
  const zip = makeZip({ "astra-gi.toml": t, "foo/runtime.dll": "x" });
  const c = await run({ zip, manifestId: "astra-staging-author.foo-engine", version: "0.1.0", github: fakeGithub({ zip, release: { ...fixture("release.json"), tag_name: "v0.1.0" } }), request: { ...REQUEST, tag: "v0.1.0" }, certificate: { sourceRepositoryRef: "refs/tags/v0.1.0" } });
  assert.ok(codes(c).includes("E_ENGINE_CODE_RESERVED"), JSON.stringify(c.findings));
});

// ── the licence (the registry's policy/spdx-allowlist.json, vendored) ────
//
// The allowlist matches the manifest's WHOLE licence string: an expression
// is allowed when it is listed, never because its operands are. astra-reshade
// and astra-in-death-stranding declare the first one below; until the pin
// moved to astra-registry #498 every release of both was refused.

const withLicence = (licence) => stagingZip(fixtureText("astra-gi.toml").replace('license = "MIT"', `license = "${licence}"`));

test("the licence expression MIT AND BSD-3-Clause AND CC0-1.0 is on the allowlist and is listed", async () => {
  const c = await run({ zip: withLicence("MIT AND BSD-3-Clause AND CC0-1.0") });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.ok(!codes(c).includes("E_LICENCE_NOT_ALLOWED"));
});

for (const licence of ["MIT AND BSD-3-Clause", "BSD-3-Clause AND MIT AND CC0-1.0", "MIT AND BSD-3-Clause AND CC0-1.0 ", "mit and bsd-3-clause and cc0-1.0", "MIT AND BSD-3-Clause AND CC0-1.0 AND LicenseRef-Proprietary"]) {
  test(`the licence expression ${JSON.stringify(licence)} is not the listed one and is refused`, async () => {
    const c = await run({ zip: withLicence(licence) });
    assert.deepEqual(codes(c).filter((x) => x.startsWith("E_")), ["E_LICENCE_NOT_ALLOWED"], JSON.stringify(c.findings));
  });
}

test("first-party.json: every pin names a listed repository, a plain tag, astra-gi.zip and a sha256, once", () => {
  const ids = new Set(firstParty.repos.map((r) => r.repository_id));
  const seen = new Set();
  for (const p of firstParty.pins) {
    assert.ok(ids.has(p.repository_id), `pin ${p.tag}: repository ${p.repository_id} is not in repos[]`);
    assert.match(p.tag, /^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/);
    assert.equal(p.asset, "astra-gi.zip");
    assert.match(p.sha256, /^[0-9a-f]{64}$/);
    const k = `${p.repository_id}@${p.tag}`;
    assert.ok(!seen.has(k), `${k} is pinned twice`);
    seen.add(k);
  }
});

// ── first-party by digest pin (merged §5.1) ─────────────────────────────

function firstPartyRun({ pins = [], zip = stagingZip(fixtureText("astra-gi.toml").replace("astra-staging-author.staging-csharp-gi", "astra.peak").replace("Staging C# test integration", "Astra in PEAK")), prerelease = false, probe = fakeProbe(), state = emptyState(), tag = "v1.0.0", requirePin = true } = {}) {
  const repo = { id: 1409552680, full_name: "mihailinl/astra-peak", owner: { id: 193032699 }, private: false, visibility: "public", default_branch: "main" };
  const policy = { firstParty: { ...firstParty, pins, rule: { ...firstParty.rule, require_pin: requirePin } }, loaders };
  const gh = fakeGh({ sha: sha256(zip) });
  return ingestRelease({
    request: { repo_id: 1409552680, tag },
    policy,
    state,
    reserved,
    deps: {
      github: fakeGithub({ zip, repo, release: { ...fixture("release.json"), prerelease, tag_name: tag } }),
      gh,
      probe,
      steam: fakeSteam(),
      workdir: tmpdir(),
      now: () => 1793448000,
    },
  }).then((c) => ({ c, gh, zip, probe }));
}

test("first-party: the token-less bindings.json row sign writes for it changes nothing in ingest", async () => {
  const zip0 = (await firstPartyRun()).zip;
  const pins = [{ repository_id: 1409552680, tag: "v1.0.0", asset: "astra-gi.zip", sha256: sha256(zip0) }];
  const row = { account: "mihailinl", repo_id: 1409552680, repo_owner_id: 193032699, binding_token: null, bound_at: 1793000000, first_party: true };
  const { c, gh } = await firstPartyRun({ pins, state: emptyState({ bindings: { "1409552680": row } }) });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(gh.calls.length, 0);
  assert.deepEqual(c.entry.publisher, { account: "mihailinl", repo_id: 1409552680, repo_owner_id: 193032699 });
});

test("first-party: admitted by digest pin, with no attestation asked for", async () => {
  const zip0 = (await firstPartyRun()).zip;
  const { c, gh } = await firstPartyRun({ pins: [{ repository_id: 1409552680, tag: "v1.0.0", asset: "astra-gi.zip", sha256: sha256(zip0) }] });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(gh.calls.length, 0, "a first-party release never runs gh attestation verify");
  assert.equal(c.entry.id, "mihailinl/astra-peak");
  assert.equal(c.meta.first_party, true);
  assert.ok(!c.findings.some((f) => f.code === "E_RESERVED_ID"), "astra. ids are reserved FOR first-party");
});

test("first-party: no pin holds, a wrong pin refuses, and a GitHub prerelease with a plain tag is listed on its pin", async () => {
  const none = (await firstPartyRun()).c;
  assert.equal(none.verdict, "hold");
  assert.ok(codes(none).includes("H_FIRST_PARTY_UNPINNED"));
  const wrong = (await firstPartyRun({ pins: [{ repository_id: 1409552680, tag: "v1.0.0", asset: "astra-gi.zip", sha256: "0".repeat(64) }] })).c;
  assert.ok(codes(wrong).includes("E_PIN_MISMATCH"));
  const zip0 = (await firstPartyRun()).zip;
  const pre = (await firstPartyRun({ prerelease: true, pins: [{ repository_id: 1409552680, tag: "v1.0.0", asset: "astra-gi.zip", sha256: sha256(zip0) }] })).c;
  assert.equal(pre.verdict, "accept");
  assert.equal(pre.meta.status, "listed", "v1.0.0 has no pre-release suffix: GitHub's prerelease flag does not make the catalogue wait");
});

/**
 * One first-party release of astra.peak at `tag`/`version` (the manifest names the version the tag names),
 * pinned unless `pinned` is false. The pin is of the zip's own bytes.
 */
async function peakAt({ tag, version, prerelease, pinned = true, pin = null, requirePin = true }) {
  const text = fixtureText("astra-gi.toml").replace("astra-staging-author.staging-csharp-gi", "astra.peak").replace("Staging C# test integration", "Astra in PEAK").replace('version = "1.0.0"', `version = "${version}"`);
  const zip = stagingZip(text);
  const pins = pinned ? [{ repository_id: 1409552680, tag, asset: "astra-gi.zip", sha256: pin ?? sha256(zip) }] : [];
  return { ...(await firstPartyRun({ zip, pins, prerelease, tag, requirePin })), zip };
}

// ── first-party content rights: the pin states them (first-party.json pins[].content_confirmed) ──
//
// A first-party release has no account, so its lease never carries confirmed[]
// and no site page exists where anyone could confirm. The pin binds the exact
// zip, so a pin row carrying `content_confirmed` is the team's statement for
// those bytes' content parts.

const ANIMATION_GLB = makeGlb({ extensions: { VRMC_vrm_animation: {} }, extensionsUsed: ["VRMC_vrm_animation"] });
const ANIMATIONS_MAP = { "market.rights.animations": 1 };

/** astra.peak at v1.0.0 with the content parts of `kinds` ("animations" and/or "art"), pinned (with `map` as the pin's content_confirmed) unless `pinned` is false. */
async function peakContent({ kinds = ["animations"], map = null, pinned = true, ...rest } = {}) {
  const parts = { animations: ["animations/run.glb", ANIMATION_GLB], art: ["art/cover.png", CONTENT_PNG] };
  let manifest = fixtureText("astra-gi.toml").replace("astra-staging-author.staging-csharp-gi", "astra.peak").replace("Staging C# test integration", "Astra in PEAK");
  const files = { "BepInEx/plugins/Staging.dll": Buffer.from("not really a dll") };
  for (const kind of kinds) {
    const [file, bytes] = parts[kind];
    manifest += `\n[[integration.content]]\npath = "${file}"\nkind = "${kind}"\ntitle = "${kind}"\ncredit = "astra"\nlicence = "CC0-1.0"\n`;
    files[file] = bytes;
  }
  const zip = makeZipBytes({ "astra-gi.toml": manifest, ...files });
  const pin = { repository_id: 1409552680, tag: "v1.0.0", asset: "astra-gi.zip", sha256: sha256(zip), ...(map ? { content_confirmed: map } : {}) };
  return { ...(await firstPartyRun({ zip, pins: pinned ? [pin] : [], ...rest })), zip, pin };
}

test("first-party content: a pinned release whose pin carries content_confirmed is listed with it, and asks nobody", async () => {
  const { c, pin } = await peakContent({ map: ANIMATIONS_MAP });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.ok(!codes(c).includes("W_CONTENT_UNCONFIRMED"));
  assert.deepEqual(c.entry.content.map((p) => [p.path, p.kind]), [["animations/run.glb", "animations"]]);
  assert.deepEqual(c.entry.content_confirmed, ANIMATIONS_MAP, "the pin's own map");
  assert.notEqual(c.entry.content_confirmed, pin.content_confirmed, "a copy: the entry never aliases the policy");
});

test("first-party content: a pin that names every kind of the zip covers them all", async () => {
  const both = { ...ANIMATIONS_MAP, "market.rights.art": 2 };
  const { c } = await peakContent({ kinds: ["animations", "art"], map: both });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.deepEqual(c.entry.content_confirmed, both);
});

test("first-party content: the entry records only the texts of the kinds present, as a community entry does", async () => {
  const wide = { ...ANIMATIONS_MAP, "market.rights.art": 2, "market.rights.audio": 3, "market.rights.character": 1, "market.install.line": 1 };
  const { c } = await peakContent({ map: wide });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.deepEqual(c.entry.content_confirmed, ANIMATIONS_MAP, "no art, audio or character part: none of their texts");
  const art = await peakContent({ kinds: ["animations", "art"], map: wide });
  assert.deepEqual(art.c.entry.content_confirmed, { "market.rights.animations": 1, "market.rights.art": 2 });
});

test("first-party content: a malformed map in first-party.json is a warning, the policy loads, and that release waits", async () => {
  const { zip, pin } = await peakContent({ map: ANIMATIONS_MAP });
  for (const bad of [{}, { "market.rights.animations": 0 }, ["market.rights.animations"]]) {
    const root = tmpdir();
    fs.writeFileSync(path.join(root, "first-party.json"), JSON.stringify({ ...firstParty, pins: [{ ...pin, content_confirmed: bad }] }));
    const warnings = [];
    const policy = loadPolicy(root, { warn: (m) => warnings.push(m) });
    assert.equal(warnings.length >= 1, true, JSON.stringify(bad));
    const { c } = await firstPartyRun({ zip, pins: policy.firstParty.pins });
    assert.equal(c.verdict, "wait", JSON.stringify(c.findings));
    assert.ok(codes(c).includes("W_CONTENT_UNCONFIRMED"));
    assert.ok(!codes(c).includes("E_PIN_MISMATCH"), "the pin itself still binds the bytes");
  }
});

test("first-party content: a pin with no content_confirmed leaves the parts unconfirmed, as before", async () => {
  const { c } = await peakContent();
  assert.equal(c.verdict, "wait", JSON.stringify(c.findings));
  assert.ok(codes(c).includes("W_CONTENT_UNCONFIRMED"));
  assert.equal(c.entry, undefined);
  assert.deepEqual(c.parts.map((p) => p.kind), ["animations"], "the result door still gets the parts");
});

test("first-party content: a map that misses a kind of the zip, or names another kind's text, still waits", async () => {
  for (const map of [ANIMATIONS_MAP, { "market.rights.art": 1 }, { "market.rights.audio": 1, "market.rights.character": 1 }]) {
    const { c } = await peakContent({ kinds: ["animations", "art"], map });
    assert.equal(c.verdict, "wait", `${JSON.stringify(map)}: ${JSON.stringify(c.findings)}`);
    assert.ok(codes(c).includes("W_CONTENT_UNCONFIRMED"));
    assert.equal(c.entry, undefined);
  }
  const { c } = await peakContent({ map: { "market.rights.art": 1 } });
  assert.ok(codes(c).includes("W_CONTENT_UNCONFIRMED"), "an animations part is not covered by the art text");
});

test("first-party content: an unpinned release stays held, and its parts stay unconfirmed", async () => {
  const { c } = await peakContent({ map: ANIMATIONS_MAP, pinned: false });
  assert.ok(codes(c).includes("H_FIRST_PARTY_UNPINNED"));
  assert.ok(codes(c).includes("W_CONTENT_UNCONFIRMED"));
  assert.equal(c.entry, undefined);
  // require_pin false is no pin row, and speaks for nothing
  const open = await peakContent({ map: ANIMATIONS_MAP, pinned: false, requirePin: false });
  assert.equal(open.c.verdict, "wait", JSON.stringify(open.c.findings));
  assert.ok(codes(open.c).includes("W_CONTENT_UNCONFIRMED"));
});

test("first-party content: a pin the bytes disagree with is refused, and its map speaks for nothing", async () => {
  const { zip, pin } = await peakContent({ map: ANIMATIONS_MAP });
  const { c } = await firstPartyRun({ zip, pins: [{ ...pin, sha256: "0".repeat(64) }] });
  assert.equal(c.verdict, "refuse", JSON.stringify(c.findings));
  assert.ok(codes(c).includes("E_PIN_MISMATCH"));
  assert.ok(codes(c).includes("W_CONTENT_UNCONFIRMED"), "the map that would cover the part is the mismatched pin's");
  assert.equal(c.entry, undefined);
});

test("first-party content: a pin of another release, or two rows for the same one, speak for nothing", async () => {
  const one = await peakContent({ map: ANIMATIONS_MAP });
  const other = await firstPartyRun({ zip: one.zip, pins: [{ ...one.pin, tag: "v1.0.1" }] });
  assert.ok(codes(other.c).includes("H_FIRST_PARTY_UNPINNED") && codes(other.c).includes("W_CONTENT_UNCONFIRMED"), JSON.stringify(other.c.findings));
  const twice = await firstPartyRun({ zip: one.zip, pins: [one.pin, { ...one.pin, content_confirmed: { "market.rights.animations": 2 } }] });
  assert.ok(codes(twice.c).includes("W_CONTENT_UNCONFIRMED"), JSON.stringify(twice.c.findings));
  assert.equal(twice.c.entry, undefined);
});

test("first-party content: a community release with a pin-like member anywhere is unaffected", async () => {
  const zip = coverZip();
  const forged = {
    firstParty: { ...firstParty, pins: [...firstParty.pins, { repository_id: 900000001, tag: "v1.0.0", asset: "astra-gi.zip", sha256: sha256(zip), content_confirmed: { "market.rights.art": 1 } }] },
    loaders,
  };
  const request = { ...REQUEST, content_confirmed: { "market.rights.art": 1 } };
  const c = await run({ zip, policy: forged, request });
  assert.equal(c.verdict, "wait", JSON.stringify(c.findings));
  assert.ok(codes(c).includes("W_CONTENT_UNCONFIRMED"));
  assert.equal(c.entry, undefined);
  assert.equal(c.meta, undefined);
});

test("first-party content: a lease's confirmed[] is never read for a first-party release: only its pin states the rights", async () => {
  const { zip } = await peakContent();
  const confirmed = [{ path: "animations/run.glb", sha256: sha256(ANIMATION_GLB), text_id: "market.rights.animations", text_version: 4 }];
  const pin = { repository_id: 1409552680, tag: "v1.0.0", asset: "astra-gi.zip", sha256: sha256(zip) };
  const repo = { id: 1409552680, full_name: "mihailinl/astra-peak", owner: { id: 193032699 }, private: false, visibility: "public", default_branch: "main" };
  const c = await ingestRelease({
    request: { repo_id: 1409552680, tag: "v1.0.0", confirmed },
    policy: { firstParty: { ...firstParty, pins: [pin] }, loaders }, state: emptyState(), reserved,
    deps: { github: fakeGithub({ zip, repo, release: { ...fixture("release.json"), tag_name: "v1.0.0" } }), gh: fakeGh({ sha: sha256(zip) }), probe: fakeProbe(), steam: fakeSteam(), workdir: tmpdir(), now: () => 1793448000 },
  });
  assert.equal(c.verdict, "wait", JSON.stringify(c.findings));
  assert.match(c.findings.find((f) => f.code === "W_CONTENT_UNCONFIRMED").message, /first-party\.json pins v1\.0\.0\/astra-gi\.zip with no content_confirmed/);
  assert.equal(c.entry, undefined);
});

// ── first-party content, at accept time: the statement is read again against the policy of the day ──

test("first-party content, accept: a statement withdrawn since ingest cannot list, and cannot ride a released hold", async () => {
  const { c, pin } = await peakContent({ map: ANIMATIONS_MAP });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  const now = 1793448000;
  const policy = (...pins) => ({ ...firstParty, pins });
  const { content_confirmed: _gone, ...bare } = pin;
  const accept = (fp, candidate = c) => acceptCandidate(structuredClone(candidate), emptyState(), { reserved, now, firstParty: fp });

  assert.equal(accept(policy(pin)).result, "listed", "the statement stands: listed");
  const held = { ...structuredClone(c), verdict: "hold", findings: [{ code: "R_IDENTITY_CHANGED", message: "moved" }] };
  const release = (fp) => acceptHeldCandidate(held, emptyState(), { reserved, now, releasedBy: "moderator", firstParty: fp, rebinding: true });
  assert.equal(release(policy(pin)).result, "listed", "a hold released while the statement stands: listed");

  const withdrawn = [
    ["the map removed", policy(bare), /pins v1\.0\.0\/astra-gi\.zip with no content_confirmed/],
    ["the pin gone", policy(), /has no pin for v1\.0\.0\/astra-gi\.zip/],
    ["the pin of other bytes", policy({ ...pin, sha256: "0".repeat(64) }), /to other bytes/],
    ["the map naming another text", policy({ ...pin, content_confirmed: { "market.rights.audio": 1 } }), /lacks market\.rights\.animations/],
    ["the map emptied", policy({ ...pin, content_confirmed: {} }), /unusable content_confirmed/],
    ["two pins for the release", policy(pin, { ...pin, content_confirmed: { "market.rights.animations": 2 } }), /has 2 pins/],
  ];
  for (const [what, fp, why] of withdrawn) {
    for (const [path, r] of [["candidate", accept(fp)], ["released hold", release(fp)]]) {
      assert.equal(r.result, "refused", `${what}, ${path}: ${JSON.stringify(r)}`);
      assert.match(r.reason, /first-party and carries content parts, and first-party\.json no longer states their rights: it /);
      assert.match(r.reason, why, `${what}, ${path}`);
    }
  }
  assert.equal(accept(null).result, "refused", "no policy at all states nothing");
});

test("first-party content, accept: the statement listed is the pin's CURRENT one, never the version stored at ingest (1 -> 2)", async () => {
  const { c, pin } = await peakContent({ map: ANIMATIONS_MAP });
  assert.deepEqual(c.entry.content_confirmed, { "market.rights.animations": 1 });
  const now = 1793448000;
  const updated = { ...firstParty, pins: [{ ...pin, content_confirmed: { "market.rights.animations": 2, "market.rights.audio": 4 } }] };
  const candidate = structuredClone(c);
  const state = emptyState();
  assert.equal(acceptCandidate(candidate, state, { reserved, now, firstParty: updated }).result, "listed");
  assert.deepEqual(state.entries[0].entry.content_confirmed, { "market.rights.animations": 2 }, "the pin's version, and only the text of the kind present");
  assert.deepEqual(candidate.entry.content_confirmed, { "market.rights.animations": 1 }, "the candidate document is not edited in place");
  // a released hold takes the current statement too
  const held = { ...structuredClone(c), verdict: "hold", findings: [{ code: "R_IDENTITY_CHANGED", message: "moved" }] };
  const heldState = emptyState();
  assert.equal(acceptHeldCandidate(held, heldState, { reserved, now, releasedBy: "moderator", firstParty: updated, rebinding: true }).result, "listed");
  assert.deepEqual(heldState.entries[0].entry.content_confirmed, { "market.rights.animations": 2 });
  // and the signer signs it
  const cat = makeCatalogue();
  const file = path.join(cat.root, "first-party.json");
  const fp = JSON.parse(fs.readFileSync(file, "utf8"));
  fp.pins.push(updated.pins[0]);
  fs.writeFileSync(file, JSON.stringify(fp));
  const r = cat.sign({ candidates: [{ ...JSON.parse(JSON.stringify(c)), request: { ...c.request, lease_id: "lease-fpc-3" } }] });
  assert.deepEqual(r.accepted.map((a) => a.result), ["listed"], JSON.stringify(r.accepted));
  assert.deepEqual(cat.dist("games-index.json").signed.entries[0].content_confirmed, { "market.rights.animations": 2 });
});

test("first-party content, accept: only a first-party entry with content is held to the pin, and a community entry is not", async () => {
  const { c, pin } = await peakContent({ map: ANIMATIONS_MAP });
  const now = 1793448000;
  const noContent = await peakAt({ tag: "v1.0.0", version: "1.0.0", prerelease: false });
  assert.equal(noContent.c.entry.content.length, 0);
  assert.equal(acceptCandidate(structuredClone(noContent.c), emptyState(), { reserved, now, firstParty: { ...firstParty, pins: [{ ...pin, sha256: sha256(noContent.zip) }] } }).result, "listed", "no content: nothing to state");
  // a COMMUNITY candidate with content is held to its own confirmation (its entry's content_confirmed), never to a pin
  const community = await run({ zip: coverZip(), request: { ...REQUEST, confirmed: [COVER] } });
  assert.equal(community.verdict, "accept", JSON.stringify(community.findings));
  assert.equal(community.meta.first_party, false);
  assert.equal(acceptCandidate(structuredClone(community), emptyState(), { reserved, now, firstParty: { ...firstParty, pins: [] } }).result, "listed");
});

test("first-party content, signer: a candidate is listed on the pin's statement of the day it is signed, and refused when the file no longer holds it", async () => {
  const { c, pin } = await peakContent({ map: ANIMATIONS_MAP });
  const leased = (id) => ({ ...JSON.parse(JSON.stringify(c)), request: { ...c.request, lease_id: id } });
  for (const [id, map, result] of [["lease-fpc-1", ANIMATIONS_MAP, "listed"], ["lease-fpc-2", null, "refused"]]) {
    const cat = makeCatalogue();
    const file = path.join(cat.root, "first-party.json");
    const fp = JSON.parse(fs.readFileSync(file, "utf8"));
    fp.pins.push({ ...pin, ...(map ? { content_confirmed: map } : { content_confirmed: undefined }) });
    fs.writeFileSync(file, JSON.stringify(fp));
    const r = cat.sign({ candidates: [leased(id)] });
    assert.deepEqual(r.accepted.map((a) => a.result), [result], JSON.stringify(r.accepted));
    assert.deepEqual(cat.dist("games-index.json").signed.entries.map((e) => e.id), result === "listed" ? ["mihailinl/astra-peak"] : []);
    if (result === "listed") assert.deepEqual(cat.dist("games-index.json").signed.entries[0].content_confirmed, ANIMATIONS_MAP);
  }
});

test("first-party content: the gate takes a map only for every kind present, and says why when it does not", () => {
  const part = (kind) => ({ path: `p/${kind}`, kind, sha256: "a".repeat(64) });
  const ref = "v0.3.0/astra-gi.zip";
  const covered = firstPartyRightsGate([part("animations")], ANIMATIONS_MAP, { ref });
  assert.deepEqual(covered, { unconfirmed: [], contentConfirmed: ANIMATIONS_MAP, reason: null });
  assert.deepEqual(firstPartyRightsGate([part("animations"), part("animations")], { "market.rights.audio": 9, ...ANIMATIONS_MAP }).contentConfirmed, ANIMATIONS_MAP, "the map's other texts are left out");
  assert.deepEqual(firstPartyRightsGate([], ANIMATIONS_MAP), { unconfirmed: [], contentConfirmed: null, reason: null }, "no parts, nothing to cover (rightsGate's own answer)");
  const why = (content, map, o = { ref }) => {
    const r = firstPartyRightsGate(content, map, o);
    assert.deepEqual(r.unconfirmed, content);
    assert.equal(r.contentConfirmed, null);
    return r.reason;
  };
  assert.equal(why([part("animations")], null), `pins ${ref} with no content_confirmed`);
  assert.equal(why([part("animations")], undefined, { ref, note: "has no pin for v0.3.0/astra-gi.zip" }), "has no pin for v0.3.0/astra-gi.zip", "the pin's own note wins when it gave no map");
  assert.match(why([part("animations")], {}), /unusable content_confirmed \(names no rights text\)/);
  assert.match(why([part("animations")], { "market.rights.animations": 0 }), /unusable content_confirmed .*version 0/);
  assert.equal(why([part("animations"), part("audio")], ANIMATIONS_MAP), `pins ${ref} with a content_confirmed that lacks market.rights.audio`);
  assert.equal(why([part("audio"), part("art"), part("art")], { "market.rights.character": 1 }), `pins ${ref} with a content_confirmed that lacks market.rights.art, market.rights.audio`);
  for (const kind of ["", "terms", "command", "constructor", "__proto__", "toString", undefined]) {
    assert.match(why([part(kind)], { ...ANIMATIONS_MAP, "market.terms.line": 1, "market.rights.command": 1 }), /whose zip has part kind .*which no rights text covers/, `kind ${JSON.stringify(kind)} has no rights text`);
  }
});

test("firstPartyContentRights is the pin, then the gate: ingest, accept and promote ask the same thing", async () => {
  const { zip, pin } = await peakContent({ map: ANIMATIONS_MAP });
  const src = { repo_id: pin.repository_id, release_tag: pin.tag, asset: pin.asset, sha256: pin.sha256.toUpperCase() };
  const content = [{ path: "animations/run.glb", kind: "animations", sha256: sha256(ANIMATION_GLB) }];
  const ask = (...pins) => firstPartyContentRights({ firstParty: { ...firstParty, pins }, src, content });
  assert.deepEqual(ask(pin), { unconfirmed: [], contentConfirmed: ANIMATIONS_MAP, reason: null }, "a digest in capitals is the same digest");
  assert.deepEqual(ask(pin).contentConfirmed, firstPartyRightsGate(content, pin.content_confirmed).contentConfirmed);
  const { content_confirmed: _gone, ...bare } = pin;
  const lapsed = { "no pin": [], "no map": [bare], "other bytes": [{ ...pin, sha256: "0".repeat(64) }], "two pins": [pin, pin], "another text": [{ ...pin, content_confirmed: { "market.rights.art": 1 } }] };
  for (const [what, pins] of Object.entries(lapsed)) {
    const r = ask(...pins);
    assert.deepEqual(r.unconfirmed, content, what);
    assert.equal(r.contentConfirmed, null, what);
    assert.equal(typeof r.reason, "string", what);
  }
  assert.equal(firstPartyContentRights({ firstParty: null, src, content }).contentConfirmed, null, "no policy at all states nothing");
  assert.ok(zip);
});

test("first-party content: the wait names first-party.json and what it lacks, never the site's release page", async () => {
  const said = async (o) => {
    const { c } = await peakContent(o);
    const f = c.findings.filter((x) => x.code === "W_CONTENT_UNCONFIRMED");
    assert.equal(f.length, 1, JSON.stringify(c.findings));
    assert.doesNotMatch(f[0].message, /site|your rights confirmation/);
    return f[0].message;
  };
  assert.equal(await said({}), "1 content part(s) wait for the team's rights statement: first-party.json pins v1.0.0/astra-gi.zip with no content_confirmed: animations/run.glb");
  assert.match(await said({ kinds: ["animations", "art"], map: ANIMATIONS_MAP }), /^2 content part\(s\) wait for the team's rights statement: first-party\.json pins v1\.0\.0\/astra-gi\.zip with a content_confirmed that lacks market\.rights\.art: animations\/run\.glb, art\/cover\.png$/);
  assert.match(await said({ map: ANIMATIONS_MAP, pinned: false }), /first-party\.json has no pin for v1\.0\.0\/astra-gi\.zip: /);
  assert.match(await said({ map: { "market.rights.animations": 0 } }), /first-party\.json pins v1\.0\.0\/astra-gi\.zip with an unusable content_confirmed/);
  // a community release still points the author at the site
  const community = await run({ zip: coverZip() });
  assert.match(community.findings.find((x) => x.code === "W_CONTENT_UNCONFIRMED").message, /wait for your rights confirmation on the site's release page: art\/cover\.png$/);
});

// the catalogue's status of a first-party release: [GitHub prerelease?, tag, version] → status
const STATUS = [
  [true, "v1.0.0", "1.0.0", "listed"],
  [true, "v0.3.2", "0.3.2", "listed"],
  [true, "il2cpp-v0.8.1", "0.8.1", "listed"],
  [true, "v1.0.0+build.5", "1.0.0+build.5", "listed"],
  [true, "v1.2.3-rc.1", "1.2.3-rc.1", "prerelease"],
  [true, "v0.4.0-beta.2", "0.4.0-beta.2", "prerelease"],
  [true, "il2cpp-v0.8.1-rc.1", "0.8.1-rc.1", "prerelease"],
  [true, "v0.1.0-discovery", "0.1.0-discovery", "prerelease"],
  [true, "rc-v1.0.0", "1.0.0", "prerelease"],
  [true, "beta-v1.0.0", "1.0.0", "prerelease"],
  [true, "v0.3.2-rc.1-v0.3.2", "0.3.2", "prerelease"],
  [true, "v0.1.0-v1.2.3", "1.2.3", "prerelease"],
  [false, "v1.0.0", "1.0.0", "listed"],
  [false, "v1.2.3-rc.1", "1.2.3-rc.1", "listed"],
];
for (const [gh, tag, version, status] of STATUS) {
  test(`first-party ${tag}, ${gh ? "a GitHub prerelease" : "stable on GitHub"}: the catalogue's status is ${status}`, async () => {
    const { c } = await peakAt({ tag, version, prerelease: gh });
    assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
    assert.equal(c.meta.status, status);
    assert.equal(c.meta.github_prerelease, gh);
    assert.equal(c.meta.first_party, true);
    assert.equal(c.entry.version, version);
  });
}

test("first-party: a GitHub prerelease with a plain tag and no pin is held, never listed; the pin lists it, as listed", async () => {
  const { c, zip } = await peakAt({ tag: "v1.0.0", version: "1.0.0", prerelease: true, pinned: false });
  assert.equal(c.verdict, "hold");
  assert.deepEqual(codes(c).filter((x) => /^(H|E|W)_/.test(x)), ["H_FIRST_PARTY_UNPINNED"], JSON.stringify(c.findings));
  assert.equal(c.meta.status, "prerelease", "unpinned: ingest does not call it listed");
  assert.equal(c.meta.github_prerelease, true, "GitHub's own flag travels with the candidate, for accept to decide with the pin of that moment");
  // the signer: held, not in the index
  const cat = makeCatalogue();
  const leased = { ...JSON.parse(JSON.stringify(c)), request: { ...c.request, lease_id: "lease-fp-1" } };
  const r = cat.sign({ candidates: [leased] });
  assert.deepEqual(r.accepted.map((a) => a.result), ["held"], JSON.stringify(r));
  assert.deepEqual(cat.dist("games-index.json").signed.entries, []);
  assert.equal(cat.state("holds.json").length, 1);
  // the pin lands with the same digest: the next run admits it, listed
  const fpFile = path.join(cat.root, "first-party.json");
  const fp = JSON.parse(fs.readFileSync(fpFile, "utf8"));
  fp.pins.push({ repository_id: 1409552680, tag: "v1.0.0", asset: "astra-gi.zip", sha256: sha256(zip) });
  fs.writeFileSync(fpFile, JSON.stringify(fp));
  const r2 = cat.sign({ now: T0 + 10 });
  assert.deepEqual(r2.pinnedHoldsAdmitted.map((a) => a.result), ["listed"]);
  assert.deepEqual(cat.dist("games-index.json").signed.entries.map((e) => e.id), ["mihailinl/astra-peak"]);
});

test("first-party: require_pin false lets an unpinned release through the pin rule, but a GitHub prerelease with a plain tag is then NOT listed", async () => {
  const open = await peakAt({ tag: "v1.0.0", version: "1.0.0", prerelease: true, pinned: false, requirePin: false });
  assert.equal(open.c.verdict, "accept", JSON.stringify(open.c.findings));
  assert.equal(open.c.meta.status, "prerelease", "no pin row is no review: the listing waits for M_PROMOTE");
  const stable = await peakAt({ tag: "v1.0.0", version: "1.0.0", prerelease: false, pinned: false, requirePin: false });
  assert.equal(stable.c.meta.status, "listed", "a release GitHub does not mark prerelease is listed as ever");
});

test("first-party: a pin of other bytes refuses a GitHub prerelease with a plain tag, and no pin holds a suffixed one too", async () => {
  const wrong = (await peakAt({ tag: "v1.0.0", version: "1.0.0", prerelease: true, pin: "0".repeat(64) })).c;
  assert.equal(wrong.verdict, "refuse");
  assert.ok(codes(wrong).includes("E_PIN_MISMATCH"));
  assert.equal(wrong.entry, undefined);
  const held = (await peakAt({ tag: "v1.2.3-rc.1", version: "1.2.3-rc.1", prerelease: true, pinned: false })).c;
  assert.equal(held.verdict, "hold");
  assert.ok(codes(held).includes("H_FIRST_PARTY_UNPINNED"));
  assert.equal(held.meta.status, "prerelease");
});

test("a community prerelease is refused even with a plain tag: the first-party rule is not theirs", async () => {
  const zip = stagingZip();
  const release = { ...fixture("release.json"), prerelease: true };
  assert.equal(release.tag_name, "v1.0.0");
  const c = await run({ zip, github: fakeGithub({ zip, release }) });
  assert.equal(c.verdict, "refuse");
  assert.ok(codes(c).includes("E_PRERELEASE"));
  assert.equal(c.entry, undefined);
});

// ── [[integration.third_party]]: first-party only (manifest.md §2.11) ───────
//
// gi-probe 0.7.0 and 0.9.1 do not know the table, so the community limit is
// the catalogue's own (rules.mjs communityLimitFindings).

const THIRD_PARTY = `
[[integration.third_party]]
id = "some-mod"
name = "Some Mod"
author = "someone"
license = "MIT"
page = "https://github.com/someone/some-mod/releases/tag/v1.2.0"
url = "https://github.com/someone/some-mod/releases/download/v1.2.0/SomeMod-1.2.0.zip"
version = "1.2.0"
sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
size = 2878615
folder = "plugins/SomeMod"
keep_if_others_in = ["plugins"]

[integration.third_party.why]
en = "Petting needs Some Mod."
`;

const FIRST_PARTY_MANIFEST = fixtureText("astra-gi.toml").replace("astra-staging-author.staging-csharp-gi", "astra.peak").replace("Staging C# test integration", "Astra in PEAK");

test("a community release that names a mod by someone else is refused: community-limit{rule=third-party}", async () => {
  const c = await run({ zip: stagingZip(fixtureText("astra-gi.toml") + THIRD_PARTY) });
  assert.equal(c.verdict, "refuse");
  assert.ok(codes(c).includes("E_COMMUNITY_THIRD_PARTY"), JSON.stringify(c.findings));
  assert.ok(!codes(c).includes("E_MANIFEST_INVALID"), "the manifest itself is valid");
});

test("first-party: a mod by someone else is listed, and one off its author's GitHub release is refused", async () => {
  const zip = stagingZip(FIRST_PARTY_MANIFEST + THIRD_PARTY);
  const { c } = await firstPartyRun({ zip, pins: [{ repository_id: 1409552680, tag: "v1.0.0", asset: "astra-gi.zip", sha256: sha256(zip) }] });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  const mirror = stagingZip(FIRST_PARTY_MANIFEST + THIRD_PARTY.replace("https://github.com/someone/some-mod/releases/download/", "https://mirror.example/someone/some-mod/releases/download/"));
  const { c: m } = await firstPartyRun({ zip: mirror, pins: [{ repository_id: 1409552680, tag: "v1.0.0", asset: "astra-gi.zip", sha256: sha256(mirror) }] });
  assert.equal(m.verdict, "refuse");
  assert.ok(codes(m).includes("E_MANIFEST_INVALID"), JSON.stringify(m.findings));
});

test("a community id with the first-party prefix is reserved", async () => {
  const m = fixtureText("astra-gi.toml").replace("astra-staging-author.staging-csharp-gi", "astra.staging");
  const c = await run({ zip: stagingZip(m), manifestId: "astra.staging" });
  assert.ok(codes(c).includes("E_RESERVED_ID"));
});

test("an entry id another publisher lists is taken, and a look-alike is confusable", async () => {
  const other = { entry: { id: "astra-staging-author/staging-csharp-gi", publisher: { account: "squatter", repo_id: 1, repo_owner_id: 2 } }, meta: { manifest_id: "squatter.staging-csharp-gi" } };
  const a = await run({ state: emptyState({ entries: [other] }) });
  assert.ok(codes(a).includes("E_ID_TAKEN"));
  const look = { entry: { id: "astra-staging-author/staging-csharp-g1", publisher: { account: "squatter", repo_id: 1, repo_owner_id: 2 } }, meta: { manifest_id: "squatter.staging-csharp-g1" } };
  const b = await run({ state: emptyState({ entries: [look] }) });
  assert.ok(codes(b).includes("E_ID_CONFUSABLE"));
});

// ── the manifest id is unique across the catalogue (spec/games/manifest.md §3) ──
// The engine keys an integration's packages, inbox and games/<id>.json by
// `[integration] id`, so the first REPOSITORY to list it holds it. The staging
// release is astra-staging-author's repository 900000001, manifest id
// "astra-staging-author.staging-csharp-gi".

const STAGING_ID = "astra-staging-author.staging-csharp-gi";
/** A stored release of `manifest_id` by `account`'s repository `repo_id`. */
const holder = ({ account, repo_id, manifest_id = STAGING_ID, version = "0.0.1", status = "listed" }) => ({
  entry: { id: `${account}/${manifest_id.replace(/\./g, "-")}`, version, publisher: { account, repo_id, repo_owner_id: 800000077 }, source: { repo_id } },
  meta: { status, manifest_id },
});
/** The id findings that come from the manifest-id rule (not the entry-id rule). */
const manifestIdFindings = (c) => c.findings.filter((f) => /^E_ID_/.test(f.code) && f.message.startsWith("[integration] id "));

test("manifest id: another account's repository holds it -> E_ID_TAKEN naming the holder, though the entry ids differ", async () => {
  const c = await run({ state: emptyState({ entries: [holder({ account: "bob", repo_id: 31 })] }) });
  assert.equal(c.verdict, "refuse");
  assert.deepEqual(manifestIdFindings(c).map((f) => f.code), ["E_ID_TAKEN"]);
  assert.match(manifestIdFindings(c)[0].message, /held by bob's repository 31 \(bob\/astra-staging-author-staging-csharp-gi\)/);
});

test("manifest id: the same account's SECOND repository is another holder -> E_ID_TAKEN (compared by repo_id, not by account)", async () => {
  const c = await run({ state: emptyState({ entries: [holder({ account: "astra-staging-author", repo_id: 900000777 })] }) });
  assert.deepEqual(manifestIdFindings(c).map((f) => f.code), ["E_ID_TAKEN"]);
  assert.equal(c.findings.filter((f) => /^E_ID_/.test(f.code)).length, 1, "one holder is named once, not again by the entry-id rule");
});

test("manifest id: the same repository's next version, and a renamed or transferred account, are no finding", async () => {
  for (const account of ["astra-staging-author", "renamed-login"]) {
    const c = await run({ state: emptyState({ entries: [holder({ account, repo_id: 900000001 })] }) });
    assert.deepEqual(c.findings.filter((f) => /^E_ID_/.test(f.code)), [], account);
  }
});

test("manifest id: a look-alike another repository holds -> E_ID_CONFUSABLE; a case-only difference is the same id -> E_ID_TAKEN", async () => {
  const look = await run({ state: emptyState({ entries: [holder({ account: "bob", repo_id: 31, manifest_id: "astra-staging-author.staging-csharp-g1" })] }) });
  assert.deepEqual(manifestIdFindings(look).map((f) => f.code), ["E_ID_CONFUSABLE"]);
  const sep = await run({ state: emptyState({ entries: [holder({ account: "bob", repo_id: 31, manifest_id: "astra_staging_author.staging.csharp.gi" })] }) });
  assert.deepEqual(manifestIdFindings(sep).map((f) => f.code), ["E_ID_CONFUSABLE"], "separators fold away");
  const cased = await run({ state: emptyState({ entries: [holder({ account: "bob", repo_id: 31, manifest_id: "Astra-Staging-Author.Staging-CSharp-GI" })] }) });
  assert.deepEqual(manifestIdFindings(cased).map((f) => f.code), ["E_ID_TAKEN"], "one file name on a Windows disk");
});

test("manifest id: a withdrawn, delisted or revoked holder still holds it -- its installs keep their data under that id", async () => {
  for (const act of ["revoke", "delist", "yank"]) {
    const state = emptyState({ entries: [holder({ account: "bob", repo_id: 31 })] });
    state.withdrawn.rows.push({ repo_id: 31, versions: "*", act, reason_code: "security", at: 1793440000 });
    const c = await run({ state });
    assert.deepEqual(manifestIdFindings(c).map((f) => f.code), ["E_ID_TAKEN"], act);
  }
  const pre = await run({ state: emptyState({ entries: [holder({ account: "bob", repo_id: 31, status: "prerelease" })] }) });
  assert.deepEqual(manifestIdFindings(pre).map((f) => f.code), ["E_ID_TAKEN"], "a prerelease holds it too");
});

test("manifest id: the astra. reserve still applies, and a first-party holder's id is taken for a community repository", async () => {
  const m = fixtureText("astra-gi.toml").replace(STAGING_ID, "astra.peak");
  const c = await run({ zip: stagingZip(m), state: emptyState({ entries: [holder({ account: "mihailinl", repo_id: 1409552680, manifest_id: "astra.peak" })] }) });
  assert.ok(codes(c).includes("E_RESERVED_ID"));
  assert.deepEqual(manifestIdFindings(c).map((f) => f.code), ["E_ID_TAKEN"]);
});

test("manifest id: a first-party repository takes an id another first-party repository holds (a successor), never a third party's", async () => {
  // astra-peak (1409552680) and astra-reshade (1412685270) are both rows of first-party.json
  const moved = (await firstPartyRun({ state: emptyState({ entries: [holder({ account: "mihailinl", repo_id: 1412685270, manifest_id: "astra.peak" })] }) })).c;
  assert.deepEqual(moved.findings.filter((f) => /^E_ID_/.test(f.code)), []);
  const third = (await firstPartyRun({ state: emptyState({ entries: [holder({ account: "bob", repo_id: 31, manifest_id: "astra.peak" })] }) })).c;
  assert.deepEqual(manifestIdFindings(third).map((f) => f.code), ["E_ID_TAKEN"]);
});

test("manifest id: a stored release without meta.manifest_id stops the run, never frees a name silently", async () => {
  const bare = holder({ account: "bob", repo_id: 31 });
  delete bare.meta.manifest_id;
  await assert.rejects(run({ state: emptyState({ entries: [bare] }) }), /carries no meta\.manifest_id/);
});

// ── the lease: the pull model (lane C design §0 findings 1-3, §1.3, §1.6) ──

const coverZip = () => makeZipBytes({
  "astra-gi.toml": withCoverArt(),
  "BepInEx/plugins/Staging.dll": Buffer.from("not really a dll"),
  "art/cover.png": CONTENT_PNG,
});
const COVER = { path: "art/cover.png", sha256: sha256(CONTENT_PNG), text_id: "market.rights.art", text_version: 3 };

test("rights gate: a part the author has not confirmed waits (W_CONTENT_UNCONFIRMED), is never listed, and is reported with its parts", async () => {
  const c = await run({ zip: coverZip() });
  assert.equal(c.verdict, "wait", JSON.stringify(c.findings));
  assert.ok(codes(c).includes("W_CONTENT_UNCONFIRMED"));
  assert.equal(c.entry, undefined, "a wait carries no entry");
  assert.deepEqual(c.parts.map((p) => [p.path, p.kind, p.sha256]), [["art/cover.png", "art", sha256(CONTENT_PNG)]], "the result door needs the parts to ask about");
});

test("rights gate: a confirmation covers a part only at the SAME path and the SAME sha256", async () => {
  const otherSha = await run({ zip: coverZip(), request: { ...REQUEST, confirmed: [{ ...COVER, sha256: "a".repeat(64) }] } });
  assert.equal(otherSha.verdict, "wait", "a changed file is asked about again");
  assert.ok(codes(otherSha).includes("W_CONTENT_UNCONFIRMED"));
  const otherPath = await run({ zip: coverZip(), request: { ...REQUEST, confirmed: [{ ...COVER, path: "art/other.png" }] } });
  assert.equal(otherPath.verdict, "wait");
});

test("rights gate: a confirmation covers a part only under the text of the part's own kind", async () => {
  const wrong = async (text_id) => run({ zip: coverZip(), request: { ...REQUEST, confirmed: [{ ...COVER, text_id }] } });
  for (const other of ["market.rights.animations", "market.rights.audio", "market.rights.character", "market.rights.command", "market.terms.line", "market.rights.artwork"]) {
    const c = await wrong(other);
    assert.equal(c.verdict, "wait", `${other}: ${JSON.stringify(c.findings)}`);
    assert.ok(codes(c).includes("W_CONTENT_UNCONFIRMED"));
    assert.equal(c.entry, undefined);
  }
  // the right text beside a wrong one for the same file: the right one covers, and only it is recorded
  const both = await run({ zip: coverZip(), request: { ...REQUEST, confirmed: [{ ...COVER, text_id: "market.rights.audio", text_version: 7 }, COVER] } });
  assert.equal(both.verdict, "accept", JSON.stringify(both.findings));
  assert.deepEqual(both.entry.content_confirmed, { "market.rights.art": 3 });
});

test("rights gate: full coverage lists the release with content_confirmed {text_id: text_version}, and no account", async () => {
  const c = await run({ zip: coverZip(), request: { ...REQUEST, confirmed: [COVER, { path: "art/gone.png", sha256: "b".repeat(64), text_id: "market.rights.audio", text_version: 2 }] } });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.deepEqual(c.entry.content_confirmed, { "market.rights.art": 3 }, "the text version the part was confirmed under, and only the texts a present part used");
});

test("rights gate: a release with no content parts needs no confirmation and says none", async () => {
  const c = await run();
  assert.equal(c.verdict, "accept");
  assert.equal(c.entry.content_confirmed, undefined);
});

test("binding: the owner-file line's SHA-256 must be the lease's binding_token_sha256", async () => {
  const zip = stagingZip();
  const good = await run({ zip });
  assert.equal(good.verdict, "accept", JSON.stringify(good.findings));
  const bad = await run({ zip, request: { ...REQUEST, binding_token_sha256: bindingTokenSha256("someoneElsesToken_0123456789") } });
  assert.equal(bad.verdict, "refuse");
  assert.ok(codes(bad).includes("E_UNBOUND"));
  // bound, and the tag's line is the listed one but not the service's current binding
  const stale = await run({ zip, state: emptyState({ bindings: { 900000001: BINDING } }), request: { ...REQUEST, binding_token_sha256: bindingTokenSha256("aNewlyMintedToken_0123456789") } });
  assert.ok(codes(stale).includes("E_UNBOUND"), JSON.stringify(stale.findings));
  // bound, the line is the listed one, and the lease names no binding (nothing to compare)
  const same = await run({ zip, state: emptyState({ bindings: { 900000001: BINDING } }), request: { ...REQUEST, binding_token_sha256: null } });
  assert.equal(same.verdict, "accept", JSON.stringify(same.findings));
});

test("account: a first binding names the repository owner's GitHub login, never an account the request carries (ID-1, BOT-10)", async () => {
  const c = await run({ request: { ...REQUEST, account: "minice-subject-0042" } });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(c.entry.publisher.account, "astra-staging-author");
  assert.equal(c.meta.binding.account, "astra-staging-author");
  assert.ok(!JSON.stringify(c).includes("minice-subject-0042"), "no request account reaches the candidate");
  // a renamed owner keeps the login it was first bound under
  const zip = stagingZip();
  const renamed = { ...fixture("repo.json"), owner: { id: 800000001, login: "renamed-author" } };
  const later = await run({ zip, github: fakeGithub({ zip, repo: renamed }), state: emptyState({ bindings: { 900000001: BINDING } }) });
  assert.equal(later.entry.publisher.account, "astra-staging-author");
});

test("parseRequest: a lease item, strictly; no account, token or subject member is accepted", () => {
  const ok = parseRequest({ lease_id: "L-1", repo_id: 900000001, tag: null, binding_token_sha256: "c".repeat(64), confirmed: [COVER], extra: 1 });
  assert.deepEqual(ok, { lease_id: "L-1", repo_id: 900000001, tag: null, binding_token_sha256: "c".repeat(64), confirmed: [COVER] });
  const bad = (doc, re) => assert.throws(() => parseRequest(doc), re);
  bad({ ...ok, lease_id: "../x" }, /lease_id/);
  bad({ ...ok, binding_token_sha256: "C".repeat(64) }, /binding_token_sha256/);
  bad({ ...ok, binding_token_sha256: "c".repeat(63) }, /binding_token_sha256/);
  bad({ ...ok, confirmed: [{ ...COVER, text_version: 0 }] }, /confirmed\[0\]/);
  // a text id is dot-separated segments, each [a-z][a-z0-9_-]* (games-index-v1 content_confirmed)
  for (const id of ["market..rights", "market.rights.", ".market", "Market.rights", "market.9rights"]) {
    bad({ ...ok, confirmed: [{ ...COVER, text_id: id }] }, /confirmed\[0\]/);
  }
  bad({ ...ok, confirmed: [COVER, { ...COVER, path: "b.png", text_version: 4 }] }, /CURRENT version/);
  for (const k of ["account", "binding_token", "subject"]) bad({ ...ok, [k]: "x" }, new RegExp(k));
});

test("Check now: a lease with no tag ingests the latest stable release, and a repository with none is refused", async () => {
  const zip = stagingZip();
  const c = await run({ zip, request: { ...REQUEST, tag: null } });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(c.request.tag, "v1.0.0");
  assert.equal(c.request.lease_id, "lease-1");
  const none = await run({ zip, request: { ...REQUEST, tag: null }, github: fakeGithub({ zip, latest: null }) });
  assert.ok(codes(none).includes("E_RELEASE_NOT_FOUND"));
  assert.equal(none.request.tag, null);
});

// ── gi-probe 0.9.1's subcommands, by release (lib/probe.mjs's table) ─────

function fooFoundation(probe) {
  const zip = makeZip({ "astra-gi.toml": fixtureText("foo-engine.toml"), "foo/runtime.dll": "x" });
  return run({ zip, probe, github: fakeGithub({ zip, release: { ...fixture("release.json"), tag_name: "v0.1.0" } }), request: { ...REQUEST, tag: "v0.1.0" }, certificate: { sourceRepositoryRef: "refs/tags/v0.1.0" } });
}

test("a community integration runs check alone, --provenance community, with loaders[] as the bare array check.rs reads", async () => {
  const probe = fakeProbe();
  const c = await run({ probe });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.deepEqual(probe.calls.map((a) => a[0]), ["check"]);
  const [argv] = probe.calls;
  assert.equal(argv[argv.indexOf("--provenance") + 1], "community");
  const list = JSON.parse(fs.readFileSync(argv[argv.indexOf("--loaders") + 1], "utf8"));
  assert.ok(Array.isArray(list) && list.length > 0);
  for (const l of list) assert.deepEqual(Object.keys(l).sort(), ["default_enabled", "name", "sha256"]);
  assert.deepEqual(c.meta.probe, { name: "gi-probe", version: "0.9.1", source_tree_sha256: PIN_091.source_tree_sha256, ran: ["check"], notices: [] });
});

test("a foundation that owns a code runs validate-descriptor on its astra-gi.toml as shipped; a digest it disagrees on refuses", async () => {
  const probe = fakeProbe();
  const c = await fooFoundation(probe);
  assert.ok(!codes(c).some((x) => /PROBE/.test(x)), JSON.stringify(c.findings));
  assert.deepEqual(probe.calls.map((a) => a[0]), ["check", "validate-descriptor"]);
  const shipped = probe.calls[1][1];
  assert.equal(fs.readFileSync(shipped, "utf8"), fixtureText("foo-engine.toml"));
  const d = await fooFoundation(fakeProbe({ "validate-descriptor": { descriptor_sha256: "c".repeat(64) } }));
  assert.ok(codes(d).includes("E_PROBE_DISAGREES"), JSON.stringify(d.findings));
  // validate-descriptor's refusal is gi-probe's, said once even when check says it too
  const lint = { code: "descriptor-too-broad", step: 2, field: "engine.rules", detail: "anchored on a generic name", params: { reason: "generic-name" } };
  const e = await fooFoundation(fakeProbe({ check: { findings: [lint] }, "validate-descriptor": { findings: [lint] } }));
  assert.equal(e.findings.filter((f) => f.probe_code === "descriptor-too-broad").length, 1);
});

test("first-party: a 0.2.7 source of its own repository runs compat (R30); compat's refusal refuses, and other releases never run it", async () => {
  const zip0 = (await firstPartyRun()).zip;
  const pins = [{ repository_id: 1409552680, tag: "v1.0.0", asset: "astra-gi.zip", sha256: sha256(zip0) }];
  const { c, probe } = await firstPartyRun({ pins });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.deepEqual(probe.calls.map((a) => a[0]), ["check", "compat"]);
  const [check, compat] = probe.calls;
  assert.equal(check[check.indexOf("--provenance") + 1], "first-party");
  assert.equal(compat[compat.indexOf("--source") + 1], "astra.peak");
  assert.equal(compat[compat.indexOf("--tag") + 1], "v1.0.0");
  assert.equal(compat[compat.indexOf("--asset") + 1], "astra-gi.zip");
  assert.equal(compat[compat.indexOf("--sha256") + 1], sha256(zip0));
  assert.ok(!compat.includes("--prerelease"));
  assert.deepEqual(c.meta.probe.ran, ["check", "compat"]);
  // compat.rs's own refusal (tests/gi_probe.rs l.1297-1300: verdict fail, findings)
  const refused = (await firstPartyRun({ pins, probe: fakeProbe({ compat: { findings: [{ code: "needs-newer-astra", step: 1, detail: "uses ${astra_pack_inbox}", params: { min_astra: "0.2.8", placeholder: "astra_pack_inbox" } }] } }) })).c;
  assert.ok(refused.findings.some((f) => f.code === "E_PROBE" && f.probe_code === "needs-newer-astra"), JSON.stringify(refused.findings));
  // a prerelease is judged as one
  const pre = await firstPartyRun({ pins, prerelease: true });
  assert.ok(pre.probe.calls[1].includes("--prerelease"));
  // a first-party id 0.2.7 never installed: no compat (compat.rs l.142-150 would exit 2)
  const fresh = stagingZip(fixtureText("astra-gi.toml").replace("astra-staging-author.staging-csharp-gi", "astra.new-game").replace("Staging C# test integration", "Astra in a new game"));
  const n = await firstPartyRun({ zip: fresh });
  assert.deepEqual(n.probe.calls.map((a) => a[0]), ["check"]);
  // a community release: never
  const probe2 = fakeProbe();
  await run({ probe: probe2 });
  assert.ok(!probe2.calls.some((a) => a[0] === "compat"));
});

// ── a first-party release Astra 0.2.7 cannot run (gi-probe compat needs-newer-astra) ──

const NEWER = { code: "needs-newer-astra", step: 1, detail: "uses ${astra_pack_inbox}", params: { min_astra: "0.2.8", placeholder: "astra_pack_inbox", refused: "unknown-placeholder" } };

/** PEAK 0.4.x's shape: a [[files]] rule into ${astra_pack_inbox}, and min_astra as given (null: none). */
async function peakLike({ minAstra = "0.2.8", prerelease = true, findings = [NEWER], tag = "v1.0.0", version = "1.0.0" } = {}) {
  let text = fixtureText("astra-gi.toml").replace("astra-staging-author.staging-csharp-gi", "astra.peak").replace("Staging C# test integration", "Astra in PEAK");
  if (minAstra !== null) text = text.replace('version = "1.0.0"\n', `version = "${version}"\nmin_astra = "${minAstra}"\n`);
  else text = text.replace('version = "1.0.0"\n', `version = "${version}"\n`);
  text += '\n[[files]]\nfrom = "astra/packs/**"\nto = "${astra_pack_inbox}/"\n';
  const zip = makeZip({ "astra-gi.toml": text, "BepInEx/plugins/Staging.dll": "not really a dll", "astra/packs/hat.astrapack.txt": "x" });
  const pins = [{ repository_id: 1409552680, tag, asset: "astra-gi.zip", sha256: sha256(zip) }];
  return (await firstPartyRun({ zip, pins, prerelease, tag, probe: fakeProbe({ compat: { findings } }) })).c;
}

test("needs-newer-astra: a first-party GitHub prerelease declaring min_astra 0.2.8 is listed for 0.2.8+, marked never to be made stable", async () => {
  const c = await peakLike();
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.ok(!c.findings.some((f) => f.probe_code === "needs-newer-astra"), JSON.stringify(c.findings));
  assert.equal(c.entry.min_astra, "0.2.8");
  assert.equal(c.meta.status, "listed", "a plain tag: the catalogue lists it, GitHub keeps it a prerelease (lib/promote.mjs reads the marker)");
  assert.equal(c.meta.compat_floor, "0.2.8");
});

test("needs-newer-astra: the same release under a suffixed tag keeps the marker and waits for M_PROMOTE", async () => {
  const c = await peakLike({ tag: "v1.0.0-rc.1", version: "1.0.0-rc.1" });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(c.meta.status, "prerelease");
  assert.equal(c.meta.compat_floor, "0.2.8");
});

test("needs-newer-astra: a declared min_astra above compat's floor is the entry's", async () => {
  const c = await peakLike({ minAstra: "0.2.9" });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(c.entry.min_astra, "0.2.9");
  assert.equal(c.meta.compat_floor, "0.2.8");
});

test("needs-newer-astra: no min_astra in the manifest is refused as before (the 0.2.8 default is not the author's word)", async () => {
  const c = await peakLike({ minAstra: null });
  assert.equal(c.verdict, "refuse");
  const f = c.findings.find((x) => x.code === "E_PROBE" && x.probe_code === "needs-newer-astra");
  assert.ok(f, JSON.stringify(c.findings));
  assert.match(f.message, /declares integration\.min_astra = "0\.2\.8" or later; it declares none$/);
  assert.equal(c.entry, undefined);
});

test("declared min_astra: a prerelease compat has nothing against still keeps the author's floor, so it is never made stable for 0.2.7", async () => {
  const c = await peakLike({ minAstra: "0.2.9", findings: [] });
  assert.equal(c.verdict, "accept", JSON.stringify(c.findings));
  assert.equal(c.entry.min_astra, "0.2.9");
  assert.equal(c.meta.status, "listed");
  assert.equal(c.meta.compat_floor, "0.2.9");
});

test("declared min_astra: a STABLE release that needs a newer Astra than 0.2.7 is refused, whatever compat says", async () => {
  const c = await peakLike({ minAstra: "0.2.9", findings: [], prerelease: false });
  assert.equal(c.verdict, "refuse");
  const said = c.findings.filter((x) => x.code === "E_STABLE_NEEDS_NEWER_ASTRA");
  assert.equal(said.length, 1, JSON.stringify(c.findings));
  assert.match(said[0].message, /declares integration\.min_astra = "0\.2\.9".*Publish it as a prerelease/);
  const both = await peakLike({ minAstra: "0.2.9", prerelease: false });
  assert.equal(both.findings.filter((x) => x.code === "E_STABLE_NEEDS_NEWER_ASTRA").length, 1, "said once");
});

test("declared min_astra: none, or one 0.2.7 meets, leaves a release as it was", async () => {
  for (const minAstra of [null, "0.2.7"]) {
    const c = await peakLike({ minAstra, findings: [], prerelease: false });
    assert.equal(c.verdict, "accept", `${minAstra}: ${JSON.stringify(c.findings)}`);
    assert.equal(c.meta.compat_floor, undefined);
  }
});

test("needs-newer-astra: a declared min_astra below compat's floor is refused", async () => {
  const c = await peakLike({ minAstra: "0.2.7" });
  assert.equal(c.verdict, "refuse");
  const f = c.findings.find((x) => x.code === "E_PROBE" && x.probe_code === "needs-newer-astra");
  assert.ok(f, JSON.stringify(c.findings));
  assert.match(f.message, /it declares "0\.2\.7"$/);
});

test("needs-newer-astra: a STABLE release is refused, because Astra 0.2.7 installs the newest stable GitHub release", async () => {
  const c = await peakLike({ prerelease: false });
  assert.equal(c.verdict, "refuse");
  const f = c.findings.find((x) => x.code === "E_STABLE_NEEDS_NEWER_ASTRA");
  assert.ok(f, JSON.stringify(c.findings));
  assert.equal(f.probe_code, "needs-newer-astra");
  assert.match(f.message, /reaches Astra 0\.2\.7's users: 0\.2\.7 installs the newest stable release .* Publish it as a prerelease/);
  assert.ok(!c.findings.some((x) => x.code === "E_PROBE"), JSON.stringify(c.findings));
});

test("needs-newer-astra: any other compat finding beside it still refuses, and is said", async () => {
  // only needs-newer-astra is ever waived, whatever another code's params say
  const other = { code: "unsafe-target", step: 2, detail: "writes outside the profile", params: { min_astra: "0.2.8" } };
  const c = await peakLike({ findings: [NEWER, other] });
  assert.equal(c.verdict, "refuse");
  assert.ok(c.findings.some((x) => x.code === "E_PROBE" && x.probe_code === "unsafe-target"), JSON.stringify(c.findings));
  assert.equal(c.entry, undefined);
  // a needs-newer-astra floor that is not a version is gi-probe's refusal as ever
  const odd = await peakLike({ findings: [{ ...NEWER, params: { ...NEWER.params, min_astra: "next" } }] });
  assert.equal(odd.verdict, "refuse");
  assert.ok(odd.findings.some((x) => x.code === "E_PROBE" && x.probe_code === "needs-newer-astra"), JSON.stringify(odd.findings));
});

test("needs-newer-astra: two placeholders with two floors take the higher, and the manifest must reach it", async () => {
  const higher = { ...NEWER, detail: "uses ${astra_next}", field: "files[1].to", params: { min_astra: "0.2.9", placeholder: "astra_next", refused: "unknown-placeholder" } };
  const low = await peakLike({ findings: [NEWER, higher] });
  assert.equal(low.verdict, "refuse", "0.2.8 declared, 0.2.9 needed");
  const ok = await peakLike({ minAstra: "0.2.9", findings: [NEWER, higher] });
  assert.equal(ok.verdict, "accept", JSON.stringify(ok.findings));
  assert.equal(ok.meta.compat_floor, "0.2.9");
  assert.equal(ok.entry.min_astra, "0.2.9");
});

test("a knowledge folder over 64 MiB is refused by its declared size, before an entry is inflated", () => {
  // review finding: the cap was checked after z.read(), so one huge entry was inflated in full first
  const zip = path.join(tmpdir("kb-cap-"), "big.zip");
  execFileSync("python3", ["-c", [
    "import sys, zipfile",
    "with zipfile.ZipFile(sys.argv[1], 'w', zipfile.ZIP_DEFLATED) as z:",
    "    z.writestr('astra/knowledge/small.md', 'ok')",
    "    z.writestr('astra/knowledge/zeros.bin', bytes(65 * 1024 * 1024))",
  ].join("\n"), zip]);
  const r = folderPartDigest(zip, "astra/knowledge");
  assert.equal(r.ok, false);
  assert.match(r.error, /holds more than 67108864 bytes/);
});

// ── [integration.description] (manifest.md §2.10) ───────────────────────
const withDescription = (table) => stagingZip(fixtureText("astra-gi.toml").replace("\n[target]", `\n[integration.description]\n${table}\n\n[target]`));

test("description: the manifest's [integration.description] is copied into the entry, per locale", async () => {
  const c = await run({ zip: withDescription('en = "Climb together."\nru = "Лазайте вместе."') });
  assert.deepEqual(c.entry.description, { en: "Climb together.", ru: "Лазайте вместе." }, JSON.stringify(c.findings));
});

test("description: no table gives {}", async () => {
  const c = await run();
  assert.deepEqual(c.entry.description, {});
});

test("description: no en, a bad locale key, a 601-code-point text and a non-string are each refused E_MANIFEST_INVALID", async () => {
  for (const table of ['ru = "Лазайте вместе."', 'en = "ok"\nEnglish = "x"', `en = "${"я".repeat(601)}"`, "en = 5"]) {
    const c = await run({ zip: withDescription(table) });
    assert.ok(codes(c).includes("E_MANIFEST_INVALID"), `${table.slice(0, 30)}: ${JSON.stringify(c.findings)}`);
  }
  // 33 locales, and a bidi override or a control character in a text (the vendored schema's own rules)
  const many = Array.from({ length: 33 }, (_, i) => `${String.fromCharCode(97 + (i % 26))}${String.fromCharCode(97 + Math.floor(i / 26))} = "x"`).join("\n").replace("aa = ", "en = ");
  for (const table of [many, 'en = "abc\\u202Edef"', 'en = "abc\\u0007def"', 'en = "abc\\u007Fdef"']) {
    const c = await run({ zip: withDescription(table) });
    assert.ok(codes(c).includes("E_MANIFEST_INVALID"), `${table.slice(0, 40)}: ${JSON.stringify(c.findings)}`);
  }
  const lines = await run({ zip: withDescription('en = "one\\ntwo"') });
  assert.deepEqual(lines.entry.description, { en: "one\ntwo" });
  const ok = await run({ zip: withDescription(`en = "${"я".repeat(600)}"`) });
  assert.ok(!codes(ok).includes("E_MANIFEST_INVALID"));
});
