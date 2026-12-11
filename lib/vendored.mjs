// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Minice — https://minice.ai
//
// The vendored files, and the canary that keeps them honest (K9, and K12's
// schema half).
//
// Two upstreams are copied into lib/vendor/ at a pinned commit:
//
//   * astra-registry's provenance code (bot/lib certificate, attestation and
//     their import closure). A§5.1: the canary fails when the copy differs
//     from the pin, AND when upstream changed those files after the pin, so
//     a security fix to the plugin bot's certificate checks reaches the
//     games catalogue instead of silently staying behind.
//   * AstraPlugins' schemalite.py, the spec/games schemas, reserved.yaml and
//     the index/withdrawn goldens. Every document this repository produces is
//     validated by that exact validator against those exact schemas.
//
// Each text file carries a header naming its source path and commit, ended by
// HEADER_END; everything after that line must equal `git show <sha>:<path>`
// byte for byte. A JSON file cannot carry a comment, so it is compared whole.
// The import closure keeps upstream's relative layout (bot/lib/, tools/lib/)
// so the vendored modules' own `import` lines resolve unchanged.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const VENDOR = path.join(ROOT, "lib", "vendor");

export const HEADER_END = "END OF VENDOR HEADER";

export const PINS = Object.freeze({
  "astra-registry": {
    repo: "mihailinl/astra-registry",
    sha: "920be6c65f314548e680a63ec447e4dacde931eb",
    // astra-registry main 920be6c (2026-11-26). Two of the nine vendored files changed in 6a961d6..920be6c, both additively for this repository: bot/lib/github.mjs gains commitsTouching() and reads the run's original actor and a commit's committer id (MIG-10 c, ID-63; 3eb3690, 5dbb7d4); tools/lib/canonical.mjs gains catalogueStringify() for the registry's one-member-per-line index (2a1b014), and its shared writer was refactored with jcs() and stableStringify() unchanged in output (this repository's suite is the check). The other seven are re-vendored for their header's commit alone.
    // the branch the canary watches for upstream changes after the pin
    watch: "main",
    files: [
      "bot/lib/certificate.mjs",
      "bot/lib/attestation.mjs",
      "bot/lib/roots.mjs",
      "bot/lib/sign.mjs",
      "bot/lib/binding.mjs",
      "bot/lib/github.mjs",
      "bot/lib/ownership.mjs",
      "tools/lib/canonical.mjs",
      // the `astra_team` grant rule and the first-party id policy reader (lib/publishers.mjs); self-contained, identical at origin/main cba4393
      "tools/lib/first-party.mjs",
      "policy/spdx-allowlist.json",
      // the publisher record's own schema (lib/publishers.mjs validates every record against it); a JSON file is compared whole
      "schema/publisher-v1.json",
    ],
  },
  astraplugins: {
    repo: "mihailinl/AstraPlugins",
    sha: "e6f87bacc3d317af846e49bfbd6b6dfd01b4d5ee",
    // AstraPlugins #258 head e6f87ba (adds maxProperties 32 and a character pattern to both description schemas, the §2.7 tier wording and the invalid manifests description-bidi-override and description-too-many-locales; the rest of this note describes 533340f, which it extends). Before it: #258 head 533340f (games-index-v1.md §2.7 `publishers` and the §2.1 `description` row, manifest.md §2.10 `[integration.description]`: both schemas gain the members, manifest.schema.json gains integration.description, and goldens valid-index-publishers, invalid-description-*, invalid-publishers-missing-github-id and three manifests are new; pinned to the PR head so the commit stays reachable after its merge). Before it: AstraPlugins #225 head 9501c27 (content: a GI-embedded animset whose [[clips]] rows are all `builtin:` is exempt from ingest-v1 step 10's no-clip refusal; check-content-goldens.py ingest_bundle reads ctx["embedded_in_gi"], which lib/schemacheck.py sets for every bundle; new goldens bundle-animset-builtin-only and bundle-animset-builtin-and-missing and the content archives behind them; pinned to the PR head so the commit stays reachable after the merge). Before it: AstraPlugins master fc53101 (2026-11-26, after #222). Since f87d53d the games spec gained link-v1 §5 (the game agent: wiki on demand, quiet-game answers, a game's own turn reading its GI's results, two live sessions, the game mode in the selector) with its schema fields, reserved names and vectors.
    // AstraPlugins master after #134 (e43ef33, manifest.md §2.6.1's link digest rule and vectors), #136 (c7ae74a, a kind key retires per document schema, not per kind), #144 (74224cf, spec/games-parts-bound: manifest.schema.json and games-index-v1.schema.json both gain maxItems 1024 on a GI's declared content parts, contract 6.13.0 §4.6), #146 (53ab739, the declared licence for a part with no VRM meta, G5/W1: F_CONTENT_LICENCE_DECLARED is its own flag with the same consequence as F_CONTENT_VRM_META_UNKNOWN, manifest.md §2.7.3; an avatar-classified file inside a pack part now refuses outright with E_CONTENT_AVATAR_IN_PACK; a bundle can carry both flags at once, golden bundle-two-flags), #154/#157/#158 (folded in at the 6dec4be re-pin: the command goldens' generator, the schema and content-golden checkers, and the bundle-avatar-in-pack golden), #160 (fceb8f5, capabilities-v1.md §1's command-step retry bound: a graph step's data.retry_count above 10 is E_COMMAND_FORMAT, check-content-goldens.py's derive_command enforces it and testdata/content/gen.py gains the retry-count-over-max command fixture), and #162 (8b24ab3, manifest.schema.json: an [integration] id is at most 100 characters, maxLength 100, so the catalogue's <login>/<slug> entry id never outgrows the plugins service's 100-character segment bound). #159 (a496f03, the bridge's signer-rotation step 3) and #161 (d3021cd, manifest.md §2.7's prose for the content-path control-character refusal this catalogue already enforces independently, lib/content.mjs since #17) land in this range too but touch no file this pin vendors. Then the lift (#164, master's merge commit 164f8d0, which is this pin; its commits e7ff52a, 3d7685c, ae03520 and d3e1aab; games-withdrawn-v1.md §2.2): games-withdrawn-v1.schema.json gains the optional top-level `lifts` (at most 256 of {repo_id, versions, entry_id?, lifts_at, at}), vectors.json gains fifteen withdrawn records and `withdrawn.scenarios`, and fifteen goldens are new, all listed below: a lift and no row, six near misses, no row and `lifts: []`, an entry_id read as a client reads it (accepted alone; refused beside its row, in ASCII and not), a cascade's banner and yank, two acts in one second, an unreadable entry_id in a row and in a lift, and four schema refusals. K12 holds this catalogue's own rules (lift-not-contradicted, one-act-per-second, entry-id-readable) to them. tools/check-games-goldens.py is not vendored. #163 (36e307a, manifest.md §5.1's tag rule and the served paths) is in the range and touches no file this pin vendors. Then the content entry sources (#177, b8bb1cd, merge 7067f6a: check-content-goldens.py's ingest_bundle now refuses an animset whose pack holds no clip file under clips/ with E_CONTENT_FORMAT, which the games content gate inherits for a .astrapack in a release; the rest of that range is the checker's own index-entry derivation, which this catalogue does not call, plus gen.py's matching goldens), and master 0ca3040 (#184), whose other commits (the SDK, proto, ui-kit and docs resyncs, a76cbc4's portable-command schema resync) touch no file this pin vendors. Then Link v1 (master f87d53d: #182, #183, #185, #186; aedaea8…3b7be84): manifest.schema.json makes `context` a schema PATH (was a boolean), adds `talk`, each tool's required `result` schema, `danger` and `companion`, closes the event words and gives events `speaks`; games-index-v1.schema.json's link summary gains `talk`, `low_tools` and `speaks` (games-index-v1.md §2.1, which lib/model.mjs linkOf writes); vectors.json gains six manifest goldens (vendored below), the new game-specific-link digest, and Link transcripts and AI/trigger data-schema profiles, which this catalogue does not vendor (link-v1 is a DRAFT: `link.schemas_validated` stays false, lib/probe.mjs).
    // The games content gate refuses what the content catalogue refuses by
    // calling the content contract's OWN reference code --
    // tools/check-content-goldens.py and tools/contentlite.py, vendored below
    // and imported by lib/schemacheck.py, never re-implemented: content by
    // bytes for every file, the uri rule (decoded once; raw %?#\ refused),
    // the 16 MiB / depth-128 / 32 MiB caps, an embedded .astrachar/.astrapack
    // judged by content's ingest_bundle, and a game's own archives opened one
    // level deep by content's walk_zip. The release goldens and both
    // generators are vendored so test/content.test.mjs runs every one of
    // them through this catalogue's own reading. AstraPlugins' default branch
    // is master, not main.
    watch: "master",
    files: [
      "tools/schemalite.py",
      "spec/games/reserved.yaml",
      "spec/games/schemas/games-index-v1.schema.json",
      "spec/games/schemas/games-withdrawn-v1.schema.json",
      "spec/games/schemas/manifest.schema.json",
      "spec/games/schemas/engine-descriptor-v1.schema.json",
      "testdata/games/vectors.json",
      "testdata/games/index/valid-index.json",
      "testdata/games/index/invalid-issued-at-too-far-ahead.json",
      "testdata/games/index/invalid-expiry-span-too-long.json",
      "testdata/games/index/invalid-missing-key-id.json",
      "testdata/games/index/invalid-withdrawn-moved-out.json",
      "testdata/games/index/invalid-entry-missing-kind.json",
      "testdata/games/index/invalid-anticheat-marker-bad-kind.json",
      "testdata/games/index/invalid-content-confirmed-bad-text-id.json",
      "testdata/games/index/valid-index-wikis.json",
      "testdata/games/index/valid-index-publishers.json",
      "testdata/games/index/invalid-description-bad-locale-key.json",
      "testdata/games/index/invalid-description-over-600.json",
      "testdata/games/index/invalid-publishers-missing-github-id.json",
      "testdata/games/manifests/valid/integration-description.toml",
      "testdata/games/manifests/invalid/description-missing-en.toml",
      "testdata/games/manifests/invalid/description-over-600.toml",
      "testdata/games/manifests/invalid/description-bidi-override.toml",
      "testdata/games/manifests/invalid/description-too-many-locales.toml",
      "testdata/games/index/invalid-knowledge-digest-missing.json",
      "testdata/games/index/invalid-wiki-api-http.json",
      "testdata/games/index/invalid-wiki-api-query.json",
      "testdata/games/index/invalid-wiki-row-duplicate.json",
      "testdata/games/withdrawn/valid-withdrawn.json",
      "testdata/games/withdrawn/invalid-security-not-revoke.json",
      "testdata/games/withdrawn/invalid-missing-repo-id.json",
      "testdata/games/withdrawn/invalid-bad-act-enum.json",
      "testdata/games/withdrawn/invalid-bad-reason-code-enum.json",
      "testdata/games/withdrawn/valid-lift-no-row.json",
      "testdata/games/withdrawn/valid-lift-near-miss.json",
      "testdata/games/withdrawn/valid-rows-dropped.json",
      "testdata/games/withdrawn/invalid-lift-contradicted.json",
      "testdata/games/withdrawn/invalid-lift-lifts-at-not-integer.json",
      "testdata/games/withdrawn/invalid-lift-missing-repo-id.json",
      "testdata/games/withdrawn/invalid-lift-missing-versions.json",
      "testdata/games/withdrawn/invalid-lift-unknown-member.json",
      "testdata/games/withdrawn/valid-lift-entry-id-as-a-client-reads-it.json",
      "testdata/games/withdrawn/valid-cascade-banner-and-yank.json",
      "testdata/games/withdrawn/invalid-lift-contradicted-entry-id-as-a-client-reads-it.json",
      "testdata/games/withdrawn/invalid-lift-contradicted-entry-id-unicode.json",
      "testdata/games/withdrawn/invalid-two-acts-one-second.json",
      "testdata/games/withdrawn/invalid-row-entry-id-unreadable.json",
      "testdata/games/withdrawn/invalid-lift-entry-id-unreadable.json",
      "testdata/games/manifests/valid/game-specific-link.toml",
      "testdata/games/manifests/valid/link-danger-speaks-talk.toml",
      "testdata/games/link/digest/edge.toml",
      "testdata/games/link/digest/crlf.toml",
      "testdata/games/link/digest/crlf-as-lf.toml",
      "testdata/games/manifests/valid/foundation-owns-engine.toml",
      "testdata/games/manifests/valid/foundation-shares-engine.toml",
      "testdata/games/manifests/valid/foundation-dependency-claim.toml",
      "testdata/games/manifests/valid/runner-builtin.toml",
      "testdata/games/manifests/valid/content-parts.toml",
      "testdata/games/manifests/invalid/engine-undeclared.toml",
      "testdata/games/manifests/invalid/engine-undeclared-mismatch.toml",
      "testdata/games/manifests/invalid/engine-code-reserved.toml",
      "testdata/games/manifests/invalid/loader-policy-conflict.toml",
      "testdata/games/manifests/invalid/capability-undeclared.toml",
      "testdata/games/manifests/invalid/reserved-id.toml",
      "testdata/games/manifests/invalid/reserved-name.toml",
      "testdata/games/manifests/invalid/target-anti-cheat-missing.toml",
      "testdata/games/manifests/invalid/link-too-many-tools.toml",
      "testdata/games/manifests/invalid/link-danger-unknown.toml",
      "testdata/games/manifests/invalid/link-speaks-on-trigger.toml",
      "testdata/games/manifests/invalid/link-event-unknown-word.toml",
      "testdata/games/manifests/invalid/link-context-boolean.toml",
      "testdata/games/manifests/invalid/link-tool-no-result.toml",
      "testdata/games/manifests/invalid/unknown-top-level-key.toml",
      "testdata/games/manifests/invalid/content-kind-not-allowed.toml",
      "testdata/games/manifests/invalid/content-path-traversal.toml",
      "testdata/games/manifests/invalid/integration-uses-reserved.toml",
      "testdata/games/manifests/invalid/content-parts-over-1024.toml",
      "testdata/games/manifests/valid/link-danger-game.toml",
      "testdata/games/manifests/valid/link-knowledge.toml",
      "testdata/games/manifests/valid/link-24-tools.toml",
      "testdata/games/manifests/invalid/link-game-without-stop.toml",
      "testdata/games/manifests/invalid/link-stops-not-low.toml",
      "testdata/games/manifests/invalid/link-tools-over-16-without-game.toml",
      "testdata/games/manifests/invalid/link-work-ended-without-game.toml",
      "testdata/games/manifests/invalid/link-work-ended-speaks.toml",
      "testdata/games/manifests/invalid/link-knowledge-without-licence.toml",
      "testdata/games/manifests/invalid/link-knowledge-path-escapes.toml",
      "testdata/games/descriptors/hostile/hijack-updates-code-squatting.toml",
      "testdata/games/descriptors/hostile/take-recognised-game.toml",
      // the content contract's own code (spec/content/ingest-v1.md §3-§4), which
      // lib/schemacheck.py imports for every rule the two catalogues share
      "tools/contentlite.py",
      "tools/check-content-goldens.py",
      // every games content release golden, and the generator of the ones too
      // large to commit (synth), run by test/content.test.mjs
      "testdata/games/content/vrm/gen.py",
      "testdata/content/gen.py",
      // AstraPlugins #146 review item B1: a decoy avatar (real, allowed VRM
      // meta) hidden inside an animations pack -- content's own hostile
      // archive golden, reused directly as a games release's pack content
      // (a .astrapack is judged the same by ingest_bundle whichever test
      // suite's fixture it started as), to prove E_CONTENT_AVATAR_IN_PACK
      // reaches this catalogue's candidate as a refusing finding.
      "testdata/content/archives/hostile/decoy-allowed-vrm-in-animset.astrapack",
      "testdata/content/archives/valid/animset-builtin-only-in-gi.astrapack",
      "testdata/content/archives/hostile/animset-builtin-and-missing-file-in-gi.astrapack",
      "testdata/games/content/releases/allowed/art/cover.png",
      "testdata/games/content/releases/allowed/astra-gi.toml",
      "testdata/games/content/releases/allowed/character/avatar.vrm",
      "testdata/games/content/releases/animation-duplicate-key/anim/wave.glb",
      "testdata/games/content/releases/animation-duplicate-key/astra-gi.toml",
      "testdata/games/content/releases/bundle-animset-wave/astra-gi.toml",
      "testdata/games/content/releases/bundle-animset-wave/packs/wave.astrapack",
      "testdata/games/content/releases/bundle-animset-builtin-only/astra-gi.toml",
      "testdata/games/content/releases/bundle-animset-builtin-only/packs/act.astrapack",
      "testdata/games/content/releases/bundle-animset-builtin-and-missing/astra-gi.toml",
      "testdata/games/content/releases/bundle-animset-builtin-and-missing/packs/act.astrapack",
      "testdata/games/content/releases/bundle-avatar-in-pack/astra-gi.toml",
      "testdata/games/content/releases/bundle-avatar-in-pack/packs/decoy.astrapack",
      "testdata/games/content/releases/bundle-two-flags/astra-gi.toml",
      "testdata/games/content/releases/bundle-two-flags/packs/char.astrachar",
      "testdata/games/content/releases/bundle-audio-licence-undeclared/astra-gi.toml",
      "testdata/games/content/releases/bundle-audio-licence-undeclared/characters/scout.astrachar",
      "testdata/games/content/releases/bundle-gap-between-entries/astra-gi.toml",
      "testdata/games/content/releases/bundle-gap-between-entries/characters/scout.astrachar",
      "testdata/games/content/releases/bundle-glb-prohibited-beside-allowed-body/astra-gi.toml",
      "testdata/games/content/releases/bundle-glb-prohibited-beside-allowed-body/characters/scout.astrachar",
      "testdata/games/content/releases/bundle-gltf-total-over-32mib/astra-gi.toml",
      "testdata/games/content/releases/bundle-model-aiko/astra-gi.toml",
      "testdata/games/content/releases/bundle-model-aiko/characters/aiko.astrachar",
      "testdata/games/content/releases/bundle-renamed/astra-gi.toml",
      "testdata/games/content/releases/bundle-renamed/packs/wave.zip",
      "testdata/games/content/releases/bundle-vrm-metas-disagree/astra-gi.toml",
      "testdata/games/content/releases/bundle-vrm-metas-disagree/characters/scout.astrachar",
      "testdata/games/content/releases/bundle-vrm-redistribution-prohibited/astra-gi.toml",
      "testdata/games/content/releases/bundle-vrm-redistribution-prohibited/characters/scout.astrachar",
      "testdata/games/content/releases/bundle-vrm0-licence-other/astra-gi.toml",
      "testdata/games/content/releases/bundle-vrm0-licence-other/characters/scout.astrachar",
      "testdata/games/content/releases/duplicate/animations/climb.fbx",
      "testdata/games/content/releases/duplicate/astra-gi.toml",
      "testdata/games/content/releases/glb-json-over-16mib/astra-gi.toml",
      "testdata/games/content/releases/glb-named-bin/astra-gi.toml",
      "testdata/games/content/releases/glb-named-bin/data/avatar.bin",
      "testdata/games/content/releases/gltf-depth-128/astra-gi.toml",
      "testdata/games/content/releases/gltf-depth-128/models/prop.gltf",
      "testdata/games/content/releases/gltf-million-deep/astra-gi.toml",
      "testdata/games/content/releases/gltf-named-json-utf16/astra-gi.toml",
      "testdata/games/content/releases/gltf-named-json-utf16/data/avatar.json",
      "testdata/games/content/releases/gltf-named-json/astra-gi.toml",
      "testdata/games/content/releases/gltf-named-json/data/avatar.json",
      "testdata/games/content/releases/gltf-over-16mib/astra-gi.toml",
      "testdata/games/content/releases/gltf-relative-uri/astra-gi.toml",
      "testdata/games/content/releases/gltf-relative-uri/models/prop.bin",
      "testdata/games/content/releases/gltf-relative-uri/models/prop.gltf",
      "testdata/games/content/releases/gltf-too-deep/astra-gi.toml",
      "testdata/games/content/releases/gltf-too-deep/models/prop.gltf",
      "testdata/games/content/releases/gltf-total-over-32mib/astra-gi.toml",
      "testdata/games/content/releases/gltf-uri-double-encoded/astra-gi.toml",
      "testdata/games/content/releases/gltf-uri-double-encoded/models/%2e%2e/secret.bin",
      "testdata/games/content/releases/gltf-uri-double-encoded/models/prop.gltf",
      "testdata/games/content/releases/gltf-uri-escape/astra-gi.toml",
      "testdata/games/content/releases/gltf-uri-escape/models/prop.gltf",
      "testdata/games/content/releases/gltf-uri-percent/astra-gi.toml",
      "testdata/games/content/releases/gltf-uri-percent/models/..%2f..%2f..%2f..%2fetc%2fpasswd",
      "testdata/games/content/releases/gltf-uri-percent/models/prop.gltf",
      "testdata/games/content/releases/gltf-uri-space-encoded/astra-gi.toml",
      "testdata/games/content/releases/gltf-uri-space-encoded/models/data/Base Color.bin",
      "testdata/games/content/releases/gltf-uri-space-encoded/models/prop.gltf",
      "testdata/games/content/releases/gltf-utf16/astra-gi.toml",
      "testdata/games/content/releases/gltf-utf16/models/prop.gltf",
      "testdata/games/content/releases/gltf-with-bom/astra-gi.toml",
      "testdata/games/content/releases/gltf-with-bom/models/prop.gltf",
      "testdata/games/content/releases/jar-5000-entries/astra-gi.toml",
      "testdata/games/content/releases/jar-cloaked/astra-gi.toml",
      "testdata/games/content/releases/jar-cloaked/mods/avatar.jar",
      "testdata/games/content/releases/jar-glb-named-bin/astra-gi.toml",
      "testdata/games/content/releases/jar-glb-named-bin/mods/avatar.jar",
      "testdata/games/content/releases/jar-in-jar/astra-gi.toml",
      "testdata/games/content/releases/jar-in-jar/mods/outer.jar",
      "testdata/games/content/releases/jar-vrm-declared/astra-gi.toml",
      "testdata/games/content/releases/jar-vrm-declared/mods/avatar.jar",
      "testdata/games/content/releases/jar-vrm-prohibited/astra-gi.toml",
      "testdata/games/content/releases/jar-vrm-prohibited/mods/avatar.jar",
      "testdata/games/content/releases/jar-vrm-undeclared/astra-gi.toml",
      "testdata/games/content/releases/jar-vrm-undeclared/mods/avatar.jar",
      "testdata/games/content/releases/jar-zip64/astra-gi.toml",
      "testdata/games/content/releases/jar-zip64/mods/big.jar",
      "testdata/games/content/releases/json-asset-string/astra-gi.toml",
      "testdata/games/content/releases/json-asset-string/data/hero.json",
      "testdata/games/content/releases/json-many-keys-no-asset/astra-gi.toml",
      "testdata/games/content/releases/json-nested-asset/astra-gi.toml",
      "testdata/games/content/releases/json-nested-asset/data/config.json",
      "testdata/games/content/releases/json-over-16mib-nested-asset/astra-gi.toml",
      "testdata/games/content/releases/json-over-16mib-plain/astra-gi.toml",
      "testdata/games/content/releases/licence-undeclared/astra-gi.toml",
      "testdata/games/content/releases/licence-undeclared/audio/theme.ogg",
      "testdata/games/content/releases/localisation-utf16/astra-gi.toml",
      "testdata/games/content/releases/localisation-utf16/lang/credits.txt",
      "testdata/games/content/releases/localisation-utf16/lang/strings.json",
      "testdata/games/content/releases/missing/astra-gi.toml",
      "testdata/games/content/releases/pak-utf16-bom/astra-gi.toml",
      "testdata/games/content/releases/undeclared/art/cover.png",
      "testdata/games/content/releases/undeclared/astra-gi.toml",
      "testdata/games/content/releases/undeclared/audio/theme.ogg",
      "testdata/games/content/releases/vrm-named-manifest-nested/astra-gi.toml",
      "testdata/games/content/releases/vrm-named-manifest-nested/models/astra-gi.toml",
      "testdata/games/content/releases/vrm-unknown-but-declared/astra-gi.toml",
      "testdata/games/content/releases/vrm-unknown-but-declared/character/avatar.vrm",
    ],
  },
});

function commentPrefix(file) {
  if (file.endsWith(".py") || file.endsWith(".yaml") || file.endsWith(".toml")) return "# ";
  if (file.endsWith(".mjs") || file.endsWith(".js")) return "// ";
  return null; // JSON: no header possible
}

export function headerFor(upstream, file) {
  const pin = PINS[upstream];
  const p = commentPrefix(file);
  if (!p) return "";
  return [
    `${p}VENDORED from ${pin.repo} at ${pin.sha}, path ${file}.`,
    `${p}Do not edit. lib/vendored.mjs (canary K9/K12) compares everything below the next line with that commit.`,
    `${p}${HEADER_END}`,
    "",
  ].join("\n");
}

export function vendoredPath(upstream, file) {
  return path.join(VENDOR, upstream, file);
}

/** The vendored bytes with the header removed, or null when the header is wrong. */
export function stripHeader(upstream, file, bytes) {
  const header = Buffer.from(headerFor(upstream, file), "utf8");
  if (header.length === 0) return bytes;
  if (!bytes.subarray(0, header.length).equals(header)) return null;
  return bytes.subarray(header.length);
}

function gitShow(checkout, sha, file) {
  return execFileSync("git", ["-C", checkout, "show", `${sha}:${file}`], { maxBuffer: 64 * 1024 * 1024 });
}

/** Write the vendored copies from a local checkout of the upstream (used once per re-pin). */
export function vendorFrom(upstream, checkout) {
  const pin = PINS[upstream];
  for (const file of pin.files) {
    const dest = vendoredPath(upstream, file);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, Buffer.concat([Buffer.from(headerFor(upstream, file), "utf8"), gitShow(checkout, pin.sha, file)]));
  }
}

/**
 * K9 / K12: every vendored file equals the pin, and (when `upstreamRef` is
 * given) upstream has not changed any of them since.
 *
 * @param {{upstream: string, checkout?: string|null, upstreamRef?: string|null}} opts
 *   `checkout` is a local clone of the upstream holding the pinned commit.
 *   Without it only the headers and the presence of every file are checked.
 * @returns {string[]} problems; empty means the canary is green
 */
export function checkVendored({ upstream, checkout = null, upstreamRef = null }) {
  const pin = PINS[upstream];
  const problems = [];
  for (const file of pin.files) {
    const p = vendoredPath(upstream, file);
    if (!fs.existsSync(p)) {
      problems.push(`${upstream}: ${file} is not vendored`);
      continue;
    }
    const body = stripHeader(upstream, file, fs.readFileSync(p));
    if (body === null) {
      problems.push(`${upstream}: ${file} has no header naming ${pin.repo}@${pin.sha}`);
      continue;
    }
    if (checkout) {
      let want;
      try {
        want = gitShow(checkout, pin.sha, file);
      } catch (e) {
        problems.push(`${upstream}: ${file} cannot be read at ${pin.sha} in ${checkout}: ${e.message.split("\n")[0]}`);
        continue;
      }
      if (!want.equals(body)) problems.push(`${upstream}: ${file} differs from ${pin.repo}@${pin.sha}`);
    }
  }
  if (checkout && upstreamRef) {
    let changed = "";
    try {
      changed = execFileSync("git", ["-C", checkout, "diff", "--name-only", pin.sha, upstreamRef, "--", ...pin.files], {
        encoding: "utf8",
      }).trim();
    } catch (e) {
      problems.push(`${upstream}: cannot compare ${pin.sha} with ${upstreamRef}: ${e.message.split("\n")[0]}`);
    }
    for (const f of changed ? changed.split("\n") : []) {
      problems.push(`${upstream}: ${f} changed upstream after the pin (${pin.sha}..${upstreamRef}); re-vendor and re-pin`);
    }
  }
  return problems;
}
