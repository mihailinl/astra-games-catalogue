// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Minice — https://minice.ai
//
// gi-probe 0.9.1's interface, FROZEN from astra-game-launcher tag v0.9.1
// (5d1734b) by reading its source — `git show v0.9.1:<path>` — on 2026-12-19.
// No gi-probe binary was run to write this, and none is run by the tests:
// fixtures/gi-probe/fake-gi-probe.mjs answers in its place, and
// test/probe.test.mjs holds lib/probe.mjs's command lines to what this file
// says main.rs accepts.
//
// What changed from 0.7.0 (diffed source, not run): under src/bin/gi-probe/
// only check.rs (+3/-1) and compat.rs (+15/-3) differ; main.rs, descriptor.rs,
// compat-0.2.7.json, build.rs and tests/goldens/astraplugins/PIN have no diff,
// and src/plan.rs's names list (HIJACK_NAMES) is the same list, moved to
// l.298-327. So the CLI surface below (every subcommand, option, flag,
// positional count and `need`) and the report's top-level keys and their
// order are BYTE IDENTICAL to 0.7.0's. What changed is what a manifest may
// say (the library, launchers 0.8.0 and 0.9.0), and what check and compat
// report of it:
//   - `${game_root}` (0.9.0, src/game_dirs.rs): the game's install folder,
//     which holds `${game}`, the program's folder, is a `[[game_files]]`
//     destination (manifest.rs l.880-885: a game file goes below `${game}` or
//     `${game_root}`). 0.7.0 did not know the placeholder, so step 1 refused
//     any release using it as `unknown-placeholder{name=game_root}`. Anywhere
//     else it is still refused: as a variable of a launch or a config,
//     `unknown-placeholder{reason=a-game-files-destination-only}` (manifest.rs
//     l.693-698), as a `[[files]]` destination, `path-escapes{reason=files-go-
//     into-the-profile}` (l.853-858);
//   - step 7's `loaders.files[]` (check.rs l.616-625) now has a row for every
//     `${game_root}/…` game file too, beside the `${game}/…` ones, in the
//     manifest's order, its `dest` spelled `${game_root}/<path below the
//     install folder>` (package.rs `placed_files`, l.476-507); its class is
//     read off its file name as before (check.rs l.643-655). 0.7.0 kept only
//     the `${game}/…` rows;
//   - step 2's community limits (plan.rs `community_limits`, l.431-513) hold a
//     `${game_root}` game file to the same folders as a `${game}` one, from
//     that folder (`${game_root}/<name>`, `${game_root}/<id>/…`), the
//     finding's `file` spelled `${game_root}/…`; a Proton override counts only
//     a DLL directly beside the program (l.487-495). First-party releases are
//     not asked;
//   - `${astra_accessories}` (0.8.0, src/accessories.rs): the integration's
//     accessory packs for the desktop companion, a `[[files]]` destination
//     only (manifest.rs l.46-49, l.851-852; as a variable,
//     `unknown-placeholder{reason=a-files-destination-only}`, l.686-692); a
//     pack is read whole when the zip opens (`accessory-pack-invalid{pack,
//     file, reason}`). 0.7.0 refused it as an unknown placeholder;
//   - compat's NEWER_PLACEHOLDERS (compat.rs l.90-104): beside
//     `astra_pack_inbox` (0.2.8), `astra_accessories` is
//     `needs-newer-astra{min_astra=0.2.9}` and `game_root` is
//     `needs-newer-astra{min_astra=0.2.10}`; the finding's detail now reads
//     "must not reach the users of an Astra before {min}" (l.136). compat runs
//     only on a release of one of Astra 0.2.7's sources.
// 0.7.0's own change (step 3 judges the knowledge folder) and 0.5.1's (TOML
// 1.0, mods-invalid, content round 3, link.digest) stay as they were; see git
// history of this file (gi-probe-v070.mjs, gi-probe-v051.mjs).
//
// A re-pin (gi-probe.json) re-reads the new tag and edits this file in the
// same pull request; with ASTRA_GAME_LAUNCHER_REPO set, probe.test.mjs
// re-parses main.rs at the pinned tag and fails on any difference.

export const TAG = "v0.9.1";

/** `tool` of every report (main.rs l.270-276): Cargo.toml's version, build.rs's tree hash. */
export const TOOL = Object.freeze({
  version: "0.9.1",
  // build.rs l.11-17's algorithm over `git archive v0.9.1` (559 files; the
  // release's SOURCE_TREE_SHA256.txt and its tag message say the same)
  source_tree_sha256: "5914647f2ed6144abc3b9cd153760105332d4ffcdca731ae7d718a21712717e5",
});

/** `spec.sha` (descriptor.rs l.60-63: tests/goldens/astraplugins/PIN at v0.9.1, unchanged from 0.7.0). */
export const SPEC_SHA = "c7ae74ab89c200f52318a08dcf4095cd436b181f";

/** main.rs l.49. */
export const REPORT_SCHEMA = "astra.gi-probe/1";

/**
 * Every subcommand main.rs's `run` dispatches (l.449-543), with the options
 * that take a value and the flags its `Args::parse` call names, how many
 * positional arguments it takes, and the options it `need`s. Byte identical
 * to 0.7.0's ACCEPTS (see the module doc): main.rs has no diff.
 */
export const ACCEPTS = Object.freeze({
  // main.rs l.454-474: Args::parse(rest, &["zip", "source", "tag", "asset", "sha256", "previous", "notes"], &["prerelease"]); no_positional; need zip, source, tag
  compat: Object.freeze({ options: ["zip", "source", "tag", "asset", "sha256", "previous", "notes"], flags: ["prerelease"], positional: 0, required: ["zip", "source", "tag"] }),
  // main.rs l.475-500: Args::parse(rest, &["provenance", "foundation", "previous", "loaders"], &[]); one positional
  check: Object.freeze({ options: ["provenance", "foundation", "previous", "loaders"], flags: [], positional: 1, required: [] }),
  // main.rs l.501-511: Args::parse(rest, &["corpus"], &["first-party"]); one positional
  "validate-descriptor": Object.freeze({ options: ["corpus"], flags: ["first-party"], positional: 1, required: [] }),
  // main.rs l.512-531: Args::parse(rest, &["out", "label", "appid", "hint"], &[]); one positional; need out
  capture: Object.freeze({ options: ["out", "label", "appid", "hint"], flags: [], positional: 1, required: ["out"] }),
  // main.rs l.532-540: Args::parse(rest, &["source", "listing"], &["prerelease"]); no_positional; need source, listing
  pick: Object.freeze({ options: ["source", "listing"], flags: ["prerelease"], positional: 0, required: ["source", "listing"] }),
});

/** check's --provenance values (main.rs l.484-492); community is the default. */
export const PROVENANCE = Object.freeze(["first-party", "community"]);

/**
 * A command line as main.rs reads it: `Args::parse` (l.400-426) — `--name
 * value` for an option, `--flag`, anything else positional; an unknown
 * option, a missing value or an option given twice is a usage error — then
 * each subcommand's positional count, its `need`s and check's provenance.
 * @param {string[]} argv without the program name
 * @returns {{ok: true, sub: string, positional: string[], opts: Record<string, string>, flags: string[]} | {ok: false, detail: string}}
 */
export function parseLikeMain(argv) {
  if (!argv.length) return { ok: false, detail: "no subcommand" };
  const [sub, ...rest] = argv;
  const spec = Object.hasOwn(ACCEPTS, sub) ? ACCEPTS[sub] : null;
  if (!spec) return { ok: false, detail: `unknown subcommand ${JSON.stringify(sub)}` };
  const positional = [];
  const opts = {};
  const flags = [];
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg.startsWith("--")) {
      const name = arg.slice(2);
      if (spec.options.includes(name)) {
        if (i + 1 >= rest.length) return { ok: false, detail: `--${name} needs a value` };
        if (Object.hasOwn(opts, name)) return { ok: false, detail: `--${name} given twice` };
        opts[name] = rest[++i];
      } else if (spec.flags.includes(name)) {
        flags.push(name);
      } else {
        return { ok: false, detail: `unknown option --${name}` };
      }
    } else {
      positional.push(arg);
    }
  }
  if (positional.length !== spec.positional) {
    return { ok: false, detail: spec.positional === 0 ? `unexpected argument ${JSON.stringify(positional[0])}` : `${sub} takes one file` };
  }
  for (const name of spec.required) {
    if (!Object.hasOwn(opts, name)) return { ok: false, detail: `--${name} is required` };
  }
  if (sub === "check" && opts.provenance !== undefined && !PROVENANCE.includes(opts.provenance)) {
    return { ok: false, detail: `--provenance is first-party or community, not ${JSON.stringify(opts.provenance)}` };
  }
  if (sub === "capture" && opts.appid !== undefined && !/^\d+$/.test(opts.appid)) {
    return { ok: false, detail: `--appid is a number, not ${JSON.stringify(opts.appid)}` };
  }
  return { ok: true, sub, positional, opts, flags };
}

/**
 * src/bin/gi-probe/compat-0.2.7.json at v0.9.1 (sha256 81edbf0b…159c, byte
 * identical to 0.7.0's copy): the sources `compat --source` accepts
 * (compat.rs l.154-162 refuses any other id, exit 2; between 0.7.0 and 0.9.1
 * compat.rs changed only NEWER_PLACEHOLDERS and that finding's words, which
 * moved these lines by 12), with what compat reports of each (`source`,
 * compat.rs l.164-177) and `against` (l.179-181).
 */
export const COMPAT_027 = Object.freeze({
  against: {
    astra: { tag: "v0.2.7", commit: "6fea01a01c1ca4209a967ff69d9afa065bdb22bb", file: "astra-rs/astra-daemon/src/games/pins.rs" },
    launcher: { version: "0.3.1", rev: "9aa7874b60f6b10bd67411b7aad40fcc968b78bc" },
  },
  sources: [
    { id: "astra.unity", repo: "mihailinl/astra-bepinex", repo_id: 1408152993, tag_prefix: "v", asset: "astra-gi.zip", target: { runner: { engine: "unity-mono" } } },
    { id: "astra.unity-il2cpp", repo: "mihailinl/astra-bepinex", repo_id: 1408152993, tag_prefix: "v", asset: "astra-gi-il2cpp.zip", target: { runner: { engine: "unity-il2cpp" } } },
    { id: "astra.unreal", repo: "mihailinl/astra-reshade", repo_id: 1412685270, tag_prefix: "v", asset: "astra-gi.zip", target: { runner: { engine: "unreal" } } },
    { id: "astra.unreal.gta3-definitive-edition", repo: "mihailinl/astra-reshade", repo_id: 1412685270, tag_prefix: "v", asset: "astra-gi-gta3.zip", target: { game: { appid: "1546970", exe: "Gameface/Binaries/Win64/LibertyCity.exe" } } },
    { id: "astra.lethal-company", repo: "mihailinl/astra-lethal", repo_id: 1409552539, tag_prefix: "v", asset: "astra-gi.zip", target: { game: { appid: "1966720", exe: null } } },
    { id: "astra.content-warning", repo: "mihailinl/astra-content-warning", repo_id: 1409552609, tag_prefix: "v", asset: "astra-gi.zip", target: { game: { appid: "2881650", exe: null } } },
    { id: "astra.peak", repo: "mihailinl/astra-peak", repo_id: 1409552680, tag_prefix: "v", asset: "astra-gi.zip", target: { game: { appid: "3527290", exe: null } } },
    { id: "astra.repo", repo: "mihailinl/astra-repo", repo_id: 1409552749, tag_prefix: "v", asset: "astra-gi.zip", target: { game: { appid: "3241660", exe: null } } },
    { id: "astra.death-stranding", repo: "mihailinl/astra-in-death-stranding", repo_id: 1405082830, tag_prefix: "v", asset: "astra-gi-ds1.zip", target: { game: { appid: "1850570", exe: "ds.exe" } } },
    { id: "astra.death-stranding-2", repo: "mihailinl/astra-in-death-stranding", repo_id: 1405082830, tag_prefix: "v", asset: "astra-gi-ds2.zip", target: { game: { appid: "3280350", exe: "DS2.exe" } } },
    { id: "astra.gta-trilogy.gta3", repo: "mihailinl/astra-gta-trilogy", repo_id: 1427110216, tag_prefix: "v", asset: "astra-gi-gta3.zip", target: { game: { appid: "1546970", exe: "Gameface/Binaries/Win64/LibertyCity.exe" } } },
    { id: "astra.gta-trilogy.vicecity", repo: "mihailinl/astra-gta-trilogy", repo_id: 1427110216, tag_prefix: "v", asset: "astra-gi-vicecity.zip", target: { game: { appid: "1546990", exe: "Gameface/Binaries/Win64/ViceCity.exe" } } },
    { id: "astra.gta-trilogy.sanandreas", repo: "mihailinl/astra-gta-trilogy", repo_id: 1427110216, tag_prefix: "v", asset: "astra-gi-sanandreas.zip", target: { game: { appid: "1547000", exe: "Gameface/Binaries/Win64/SanAndreas.exe" } } },
  ],
});

/** src/plan.rs l.298-327 at v0.9.1 (the list is unchanged from 0.7.0; plan.rs grew above it: `${game_root}`, `${astra_accessories}` and the known loaders, the player's RED4ext shared as a Doorstop is): the names mod loaders hijack-load by (check's `loaders.hijack_names`). */
export const HIJACK_NAMES = Object.freeze([
  "winhttp.dll", "version.dll", "dwmapi.dll", "dxgi.dll", "d3d11.dll", "dinput8.dll",
  "xinput1_1.dll", "xinput1_2.dll", "xinput1_3.dll", "xinput1_4.dll", "xinput9_1_0.dll", "xinputuap.dll",
  "winmm.dll",
  "dinput.dll", "dsound.dll", "d3d8.dll", "d3d9.dll", "d3d10.dll", "d3d12.dll", "ddraw.dll", "msacm32.dll", "msvfw32.dll", "wininet.dll", "xlive.dll",
  "opengl32.dll",
]);

/** check.rs l.94-103: check's steps (unchanged from 0.7.0, whose step 3 grew the knowledge base). */
export const CHECK_STEPS = Object.freeze([
  "the launcher opens the zip and parses its manifest",
  "identity, capabilities, what a community release may place and launch, Astra Link's limits, the foundation claim and the engine descriptor",
  "every file [integration.link] names is in the zip, within its size; the knowledge base within its limits",
  "the engine descriptor claims none of the spec's negative folders",
  "built on the foundation: every file it places, placed alike",
  "code changed since the previous release",
  "the loader each game file is: none, allowlisted or other",
  "every animation, model, picture and sound is one declared part, whole, with a licence the VRM gate allows",
]);

/** compat.rs l.77-84: compat's steps (the same text as 0.7.0's; one line of the module doc above moved them). */
export const COMPAT_STEPS = Object.freeze([
  "launcher 0.3.1 opens the zip and parses its manifest",
  "Astra 0.2.7's check_manifest, and pick's tag and asset rule, for the source",
  "0.3.1 plans the same with and without the [integration.*] tables",
  "0.3.1 installs, then prepares a launch with exactly {bridge_port, bridge_token}",
  "the files under every `**` are the previous release's, or named in the notes",
  "the consent sheet's inputs are the previous release's",
]);

/** descriptor.rs l.65-93: the spec's negative folders (`negative_folders[].folder`); unchanged from 0.7.0 (descriptor.rs has no diff). */
export const NEGATIVE_FOLDERS = Object.freeze(["empty", "exe-only", "system-dlls", "steam-api-beside-exe"]);

/** main.rs l.295-317: the report's top-level keys in reading order; others follow sorted, `findings` last. */
export const KEY_ORDER = Object.freeze([
  "schema", "tool", "subcommand", "verdict", "error", "input", "source", "against", "spec", "integration",
  "descriptor", "negative_folders", "corpus", "recording", "link", "built_on", "code_changed", "release",
  "fallback", "steps", "notices",
]);
