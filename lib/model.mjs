// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Minice — https://minice.ai
//
// Questions about the catalogue's state that ingest, sign and the acts all
// ask, answered once.

import crypto from "node:crypto";

import { jcs } from "./vendor/astra-registry/tools/lib/canonical.mjs";
import { compare, isVersion } from "./semver.mjs";

export const sha256Hex = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

/** engine-descriptor-v1.md §1: the digest is sha256(JCS(parsed)). jcs refuses floats. */
export function descriptorDigest(descriptor) {
  return sha256Hex(Buffer.from(jcs(descriptor), "utf8"));
}

/** loaders[]: the seed on main, plus and minus what moderator acts changed. Rows are {name, sha256, default_enabled}. */
export function effectiveLoaders(seed, moderation) {
  const removed = new Set((moderation?.loaders?.remove ?? []).map((s) => String(s).toLowerCase()));
  const out = new Map();
  for (const row of [...(seed?.loaders ?? []), ...(moderation?.loaders?.add ?? [])]) {
    const sha = String(row.sha256).toLowerCase();
    if (removed.has(sha)) continue;
    out.set(sha, { name: row.name, sha256: sha, default_enabled: false });
  }
  return [...out.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.sha256 < b.sha256 ? -1 : 1));
}

/** Every stored release of one entry id, oldest version first. */
export function versionsOf(entries, entryId) {
  return entries
    .filter((e) => e.entry.id === entryId && isVersion(e.entry.version))
    .sort((a, b) => compare(a.entry.version, b.entry.version));
}

export function latestListed(entries, entryId) {
  const v = versionsOf(entries, entryId).filter((e) => e.meta.status === "listed");
  return v.length ? v[v.length - 1] : null;
}

/** The entry ids hosted by a repository (R43: withdrawals must then name entry_id). */
export function entryIdsInRepo(entries, repoId) {
  return [...new Set(entries.filter((e) => Number(e.entry.source.repo_id) === Number(repoId)).map((e) => e.entry.id))];
}

// Every extension gi-probe's own `is_code` counts (astra-game-launcher v0.9.1
// src/bin/gi-probe/check.rs `is_code`, unchanged from 0.5.0: `.pyd` and a
// versioned `.so.N` too), and more.
const CODE_EXT = /\.(dll|exe|so|dylib|pdb|lua|luac|js|mjs|py|pyc|pyd|jar|class|asi|wasm|sys)$|\.so\./i;

/**
 * code_changed, which ingest computes itself (it passes gi-probe no
 * --previous, having no previous zip on disk): true when
 * any file that can execute was added or changed against the previous listed
 * version's file digests. No previous version means nothing changed.
 */
export function codeChangedFromFiles(previousFiles, files) {
  if (!previousFiles) return false;
  for (const [p, d] of Object.entries(files ?? {})) {
    if (!CODE_EXT.test(p)) continue;
    if (previousFiles[p] !== d) return true;
  }
  return false;
}

/**
 * built_on (merged R13; A§4.4 M3): computed from digests, never from the
 * claim alone. `verified` only when the named foundation's FULL file set is
 * inside this bundle (every digest present). When more than one listed
 * foundation release matches in full, the earliest publication wins and a
 * tie is unverified.
 *
 * @param {{claim: {id, version, engine}|null, files: Record<string,string>, entries: {entry, meta}[]}} o
 * @returns {{entry: string, version: string, verified: boolean}|null}
 */
export function computeBuiltOn({ claim, files, entries }) {
  if (!claim) return null;
  const have = new Set(Object.values(files ?? {}));
  const candidates = entries.filter(
    (e) => e.entry.kind === "foundation" && e.meta.manifest_id === claim.id && e.entry.version === claim.version,
  );
  const full = candidates.filter((e) => {
    const need = Object.values(e.meta.files ?? {});
    return need.length > 0 && need.every((d) => have.has(d));
  });
  if (full.length === 0) {
    const named = candidates[0];
    return { entry: named ? named.entry.id : claim.id, version: claim.version, verified: false };
  }
  full.sort((a, b) => (a.meta.released_at ?? 0) - (b.meta.released_at ?? 0));
  const tie = full.length > 1 && full[0].meta.released_at === full[1].meta.released_at;
  return { entry: full[0].entry.id, version: claim.version, verified: !tie };
}

const GAME = "${game}/";
const GAME_ROOT = "${game_root}/";

/**
 * A [[game_files]] destination as `changes.game_files[].path` spells it: below
 * `${game}` (the program's folder) without the prefix, as ever; below
 * `${game_root}` (the game's install folder, launcher 0.9.0) WITH it,
 * `${game_root}/<rel>`, the way the launcher names such a file when it has no
 * game folder at hand (astra-game-launcher v0.9.1 src/package.rs
 * `PackFile::named`, l.60-68). Null for any other destination.
 */
function indexPath(to) {
  if (to.startsWith(GAME)) return to.slice(GAME.length);
  if (to.startsWith(GAME_ROOT)) return to;
  return null;
}

/**
 * `changes.game_files` (games-index-v1.md §2.1): each [[game_files]] rule as
 * the catalogue reads the zip — the path below the game folder (indexPath:
 * `<rel>` below `${game}`, `${game_root}/<rel>` below the install folder), the
 * digest of the file it places — labelled with the loader class gi-probe check
 * gave it (`loaders.files`, one row per game file in manifest order, its
 * `dest` the rule's `to` as the launcher spells it; check.rs l.609-683 at
 * 0.9.1, which rows `${game_root}/…` files too, l.616-625). Every way the two
 * readings differ is a problem — a destination below neither folder, or a
 * row for the other folder, among them: the release is then refused
 * E_PROBE_DISAGREES, never listed with one reading's label on the other's
 * file.
 * @param {object} manifest
 * @param {Record<string, string>} files the catalogue's own {path in zip: sha256}
 * @param {{dest: string, sha256: string|null, class: string}[]} rows gi-probe's
 * @returns {{gameFiles: {path, sha256, loader}[], problems: string[]}}
 */
export function gameFilesOf(manifest, files, rows) {
  const rules = Array.isArray(manifest?.game_files) ? manifest.game_files : [];
  const problems = [];
  if (rows.length !== rules.length) problems.push(`the manifest has ${rules.length} [[game_files]] and gi-probe classified ${rows.length}`);
  const gameFiles = rules.map((g, i) => {
    const to = String(g?.to ?? "");
    const path = indexPath(to);
    const sha256 = Object.hasOwn(files, String(g?.from)) ? files[String(g.from)] : null;
    const row = rows[i];
    if (sha256 === null) problems.push(`[[game_files]] ${JSON.stringify(g?.from)} is not a file of the zip the catalogue read`);
    if (path === null) problems.push(`[[game_files]] to ${JSON.stringify(to)} is below neither \${game}/ nor \${game_root}/`);
    if (row && String(row.dest).toLowerCase() !== to.toLowerCase()) problems.push(`gi-probe's game file ${i + 1} is ${row.dest}, and the manifest's is ${to}`);
    else if (row && sha256 !== null && row.sha256 !== sha256) problems.push(`gi-probe hashes ${row.dest} to ${row.sha256}, and the catalogue to ${sha256}`);
    return { path: path ?? to, sha256, loader: row?.class ?? null };
  });
  return { gameFiles, problems };
}

/**
 * The entry's `link` summary and `schema_digests` (games-index-v1.md §2.1),
 * from [integration.link] and the catalogue's own digests of the files it
 * names: the skill, each tool's `params` and each trigger's and event's
 * `data` schema. `link.digest` is manifest.md §2.6.1's consent digest: SHA-256
 * of the RFC 8785 JCS of `l`, the `[integration.link]` table exactly as
 * tomllib parsed it — no default added, absent keys stay absent. `l` is
 * already TOML-1.0-parsed JSON (readManifestFromZip / schemacheck.py's
 * `_jsonable`), and Python's tomllib already normalises a multi-line
 * string's CRLF to LF while parsing, so this layer need not do it again
 * (vectors `crlf`/`crlf-as-lf` cover that both give the same digest).
 * `probeDigest`, when gi-probe's own `check` report carries one (0.5.1+;
 * 0.5.0 does not), is compared against it: a difference becomes a problem,
 * which the caller turns into E_PROBE_DISAGREES exactly like every other
 * reading the two sides disagree on.
 * A file the manifest names that the zip does not hold is also a problem.
 * `knowledge_digest` (the knowledge folder's part digest) and `knowledge_licence`
 * are `null` when the table has no `knowledge`; the digest is the caller's
 * (schemas.mjs folderPartDigest, contentlite's part_digest), and a folder it
 * could not digest is a problem, never a null beside a named folder.
 * @param {object} manifest
 * @param {Record<string, string>} files
 * @param {string|null} [probeDigest] gi-probe check's `link.digest`, when present
 * @param {{ok: boolean, digest?: string, error?: string}|null} [knowledge] the part digest of the `knowledge` folder, when the table names one
 * @returns {{link: {context: boolean, shares_other_players: boolean, skill_digest: string|null, digest: string}|null, schemaDigests: Record<string, string>, problems: string[]}}
 */
export function linkOf(manifest, files, probeDigest = null, knowledge = null) {
  const l = manifest?.integration?.link;
  if (!l || typeof l !== "object") return { link: null, schemaDigests: {}, problems: [] };
  const problems = [];
  const digest = (p, what) => {
    if (Object.hasOwn(files, p)) return files[p];
    problems.push(`[integration.link] ${what} ${JSON.stringify(p)} is not a file of the zip the catalogue read`);
    return null;
  };
  const skill = typeof l.skill === "string" ? digest(l.skill, "skill") : null;
  const schemaDigests = {};
  const tools = Array.isArray(l.tools) ? l.tools : [];
  const events = Array.isArray(l.events) ? l.events : [];
  // games-index-v1.md §2.1 (Link v1, AstraPlugins f87d53d): every named schema's bytes are in
  // schema_digests — the `context` schema and each tool's `result` schema among them.
  const named = [
    [l.context, "context schema"],
    ...tools.map((t) => [t?.params, "tool params"]),
    ...tools.map((t) => [t?.result, "tool result"]),
    ...(Array.isArray(l.triggers) ? l.triggers : []).map((t) => [t?.data, "trigger data"]),
    ...events.map((e) => [e?.data, "event data"]),
  ];
  for (const [p, what] of named) {
    if (typeof p !== "string") continue;
    const d = digest(p, what);
    if (d) schemaDigests[p] = d;
  }
  const hasKnowledge = typeof l.knowledge === "string";
  let knowledgeDigest = null;
  if (hasKnowledge) {
    if (knowledge?.ok === true) knowledgeDigest = knowledge.digest;
    else problems.push(`[integration.link] knowledge ${JSON.stringify(l.knowledge)} has no part digest: ${knowledge?.error ?? "the catalogue did not read the folder"}`);
  }
  const linkDigest = sha256Hex(Buffer.from(jcs(l), "utf8"));
  if (typeof probeDigest === "string" && probeDigest !== linkDigest) {
    problems.push(`[integration.link] digest is ${linkDigest}, and gi-probe check's link.digest is ${probeDigest}`);
  }
  return {
    // `context`: true when the table NAMES a context schema (a path since Link v1; the old boolean
    // no longer passes the manifest schema). `talk`, `speaks`, `low_tools` and `game_tools` let a consent sheet say
    // them before anything is installed; ingest writes all four (an entry without them reads
    // false, false, 0, 0 on the client), and the two knowledge members for the game agent's knowledge base.
    link: {
      context: typeof l.context === "string",
      shares_other_players: l.shares_other_players === true,
      skill_digest: skill,
      digest: linkDigest,
      talk: l.talk === true,
      speaks: events.some((e) => e?.speaks === true),
      low_tools: tools.filter((t) => t?.danger === "low").length,
      game_tools: tools.filter((t) => t?.danger === "game").length,
      knowledge_digest: knowledgeDigest,
      knowledge_licence: hasKnowledge && typeof l.knowledge_licence === "string" ? l.knowledge_licence : null,
    },
    schemaDigests,
    problems,
  };
}

// ── a withdrawal's subject, as a client reads it ──────────────────────────
//
// A lift is matched to a row by SUBJECT and `at` (games-withdrawn-v1.md
// §2.2), and the one reading that counts is the client's: Astra
// astra-daemon/src/games/catalogue_kind.rs, `canonical_id` and
// `parse_withdrawn`. Everything here that compares two subjects (naming a
// row, the free second, the list's own checks) uses THIS, so the signer can
// never accept an act under one reading and refuse its own list under
// another.
//
//   repo_id    a JSON integer, as written
//   entry_id   absent and null are the same: none, which equals no id.
//              Otherwise Rust's `trim()` then `to_lowercase()`. Empty once
//              trimmed, or holding a control character: UNREADABLE. A client
//              cannot key such a row (and then the whole list retracts
//              nothing) and skips such a lift, so no act may write one.
//   versions   byte for byte: no trim, no normalisation
//
// JavaScript's trim() is not Rust's: it strips U+FEFF and keeps U+0085, Rust
// the reverse. So the set is spelled out (Unicode White_Space, 25 code
// points). toLowerCase() and to_lowercase() were compared over every code
// point (Node 26.13, rustc 1.99, 2026-11-10): the 1,488 mappings are equal,
// U+0130 included. That is a fact about two versions, not about the rule:
// Python 3's older tables differ from both on 28 recently added letters. So
// the list is READ with full Unicode lowercase, as a client reads it, and an
// act may only WRITE a non-ASCII character that is already lowercase
// (lib/acts.mjs entryIdProblem).

/** The most lifts the withdrawn list carries (the schema's maxItems). */
export const LIFTS_MAX = 256;
/** A lift of a security revoke stays in the list at least this long (the content kinds' 365 days). */
export const LIFT_KEEP_SECONDS = 365 * 86400;

/** The one row a client never releases without a lift. */
export const isSticky = (row) => row.act === "revoke" && row.reason_code === "security";
// The state's record of a lift says what the list's lift does not: whether a
// row it lifted was sticky, and when the signer applied it.
/** A lift record with no `sticky` member is read as sticky: the safe reading of what is not known. */
export const liftIsSticky = (lift) => lift.sticky !== false;
/** When the signer applied a lift; a record older than that member is read by its own `at`. */
export const liftAppliedAt = (lift) => lift.applied_at ?? lift.at;

const WHITE_SPACE = "\\u0009-\\u000d\\u0020\\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
const RUST_TRIM = new RegExp(`^[${WHITE_SPACE}]+|[${WHITE_SPACE}]+$`, "gu");

/**
 * An entry_id as a client keys it: `{none: true}`, `{id}` (canonical), or
 * `{unreadable: why}`.
 */
export function clientEntryId(raw) {
  if (raw === undefined || raw === null) return { none: true };
  if (typeof raw !== "string") return { unreadable: "it is not a string" };
  const id = raw.replace(RUST_TRIM, "");
  if (id === "") return { unreadable: "it is empty once trimmed" };
  if (/\p{Cc}/u.test(id)) return { unreadable: "it carries a control character" };
  return { id: id.toLowerCase() };
}

/** `-` for no entry, `=<canonical id>` for one, null when a client cannot read it. */
export function entryKey(x) {
  const e = clientEntryId(x?.entry_id);
  if (e.unreadable) return null;
  return e.none ? "-" : `=${e.id}`;
}

/** The whole subject as one string, or null when a client cannot key it. */
export function subjectKey(x) {
  const e = entryKey(x);
  return e === null ? null : `${Number(x.repo_id)}\u0000${e}\u0000${x.versions ?? ""}`;
}
