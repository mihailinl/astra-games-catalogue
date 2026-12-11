// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Minice — https://minice.ai
//
// `publishers` in the signed games index (games-index-v1.md §2.7): who stands
// behind an account, from the plugin registry's reviewed `publishers/*.json`
// records -- the same ones plugins use -- and never from a manifest.
//
// The grant rules are astra-registry's own, not new ones. Sources, at
// astra-registry cba4393 (tools/lib/first-party.mjs is vendored, identical at
// that commit; the rest is ported):
//   * loadPublishers      tools/lib/sources.mjs:418-492  the record's `owner` is
//                         its file name; `covers` logins are claimed the same
//                         way and a login two records claim is refused
//   * ownerIdOf           tools/build-index.mjs:493      the record's owner_ids
//                         entry for a login, one case-insensitive match only
//   * the astra_team rule tools/build-index.mjs:420-446 (publisherFor): a record
//                         that maps a login to someone else's first-party id
//                         gives no badge in any tier, and `astra_team` needs the
//                         owner and every `covers` login to map to the first-party
//                         id policy/first-party.json names for exactly that login
//   * the shape           tools/build-index.mjs:700-717 (usedPublishers)
// The registry does not read the clock for `verified` (sources.mjs:432: expiry
// is a check, not a silent disappearance), so neither does this: `verified_at`
// and `last_confirmed_at` pass through and the client decides what to show.
//
// What differs, because a games entry carries a NUMERIC owner id and a plugin
// listing only a login: the join is by id. An entry's
// `publisher.repo_owner_id` must equal a value of a record's `owner_ids` (its
// own account or an organisation it `covers`); a login is never compared.

import fs from "node:fs";
import path from "node:path";

import { canonicalGithubId, firstPartyClaimProblems, isFirstPartyRecord, loadFirstParty } from "./vendor/astra-registry/tools/lib/first-party.mjs";

export const PUBLISHER_SCHEMA = "astra.registry.publisher/1";
const TIERS = new Set(["astra_team", "verified"]);
const DATE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const LOGIN = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$/;

/** The record's owner_ids entry for `login`: exactly one case-insensitive key, canonical id, else null (build-index.mjs ownerIdOf). */
export function ownerIdOf(doc, login) {
  const ids = doc?.owner_ids;
  if (ids === null || typeof ids !== "object" || Array.isArray(ids) || typeof login !== "string") return null;
  const keys = Object.keys(ids).filter((k) => k.toLowerCase() === login.toLowerCase());
  return keys.length === 1 ? canonicalGithubId(ids[keys[0]]) : null;
}

function recordProblems(doc) {
  const out = [];
  if (doc?.schema !== PUBLISHER_SCHEMA) out.push(`schema is ${JSON.stringify(doc?.schema)}, not ${PUBLISHER_SCHEMA}`);
  if (typeof doc?.owner !== "string" || !LOGIN.test(doc.owner)) out.push("owner is not a GitHub login");
  if (!TIERS.has(doc?.tier)) out.push(`tier ${JSON.stringify(doc?.tier)} is not astra_team or verified`);
  if (typeof doc?.display_name !== "string" || doc.display_name.length < 1 || Array.from(doc.display_name).length > 64) out.push("display_name is not 1 to 64 characters");
  if (typeof doc?.verified_at !== "string" || !DATE.test(doc.verified_at)) out.push("verified_at is not a YYYY-MM-DD date");
  if (doc?.last_confirmed_at !== undefined && !(typeof doc.last_confirmed_at === "string" && DATE.test(doc.last_confirmed_at))) out.push("last_confirmed_at is not a YYYY-MM-DD date");
  if (doc?.description_text !== undefined && !(typeof doc.description_text === "string" && doc.description_text.length >= 1 && Array.from(doc.description_text).length <= 120)) out.push("description_text is not 1 to 120 characters");
  if (doc?.covers !== undefined && !(Array.isArray(doc.covers) && doc.covers.every((c) => typeof c === "string" && LOGIN.test(c)))) out.push("covers is not a list of logins");
  const ids = doc?.owner_ids;
  if (ids === null || typeof ids !== "object" || Array.isArray(ids)) out.push("owner_ids is not an object of login to id");
  else for (const [login, id] of Object.entries(ids)) if (canonicalGithubId(id) === null) out.push(`owner_ids.${login} is not a canonical numeric id`);
  return out;
}

/**
 * `<registry root>/publishers/*.json` and `<registry root>/policy/first-party.json`
 * as the signer needs them. Refuses (throws) on anything unreadable or
 * malformed: the daily re-sign must not quietly drop a badge. The registry's own
 * validator holds these records to the same rules, so a refusal here means the
 * registry's tree is broken, not that a record is merely unwelcome.
 *
 * @returns {{records: object[], firstParty: {ids: Set<string>, logins: Map<string, string>}}}
 */
export function loadPublisherRegistry(publishersDir) {
  let entries;
  try {
    entries = fs.readdirSync(publishersDir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  } catch (e) {
    throw new Error(`--publishers ${publishersDir} cannot be read: ${e.message}`);
  }
  const errors = [];
  const records = [];
  const claimed = new Map(); // lowercased login -> file
  for (const ent of entries) {
    const rel = `publishers/${ent.name}`;
    if (ent.isSymbolicLink()) { errors.push(`${rel} is a symlink; publishers/ holds real files only`); continue; }
    if (!ent.isFile() || !ent.name.endsWith(".json")) continue;
    let doc;
    try {
      doc = JSON.parse(fs.readFileSync(path.join(publishersDir, ent.name), "utf8"));
    } catch (e) {
      errors.push(`${rel} is not readable JSON: ${e.message}`);
      continue;
    }
    const bad = recordProblems(doc);
    if (bad.length) { errors.push(`${rel}: ${bad.join("; ")}`); continue; }
    if (doc.owner.toLowerCase() !== ent.name.slice(0, -".json".length).toLowerCase()) {
      errors.push(`${rel}: owner ${JSON.stringify(doc.owner)} does not match the file name`);
      continue;
    }
    const claims = [doc.owner, ...(doc.covers ?? [])].map((c) => c.toLowerCase());
    const taken = claims.find((c) => claimed.has(c));
    if (taken !== undefined) { errors.push(`${rel} claims ${taken}, which ${claimed.get(taken)} already claims`); continue; }
    for (const c of claims) claimed.set(c, rel);
    records.push({ file: rel, doc });
  }
  const firstParty = loadFirstParty(path.dirname(path.resolve(publishersDir)));
  if (firstParty.missing) errors.push("policy/first-party.json is missing beside publishers/ (the astra_team tier is granted only to ids in it)");
  for (const p of firstParty.problems) errors.push(p);
  if (errors.length) throw new Error(`the registry's publisher records are not usable: ${errors.join("; ")}`);
  return { records, firstParty };
}

/**
 * Does this record give a badge at all, by the registry's rules (publisherFor)?
 * A record claiming someone else's first-party id gives none in any tier, and
 * `astra_team` needs every login it speaks for to be first-party.
 */
export function recordGrants(doc, firstParty) {
  if (firstPartyClaimProblems(doc, firstParty).length) return false;
  if (doc.tier === "astra_team" && !isFirstPartyRecord(doc, firstParty, ownerIdOf)) return false;
  return true;
}

/**
 * `signed.publishers` for these entries, and the warnings a person should read.
 *
 * Per distinct entry.publisher.account: the ids its entries carry must be one;
 * the records granting that id must be one. Two ids under one login key, or two
 * records on one id, give no row for that key and a warning, because a row is
 * keyed by login but means one account, and a client compares its github_id with
 * the entry's repo_owner_id. No matching record: no row, no warning (most
 * accounts have none).
 *
 * @param {object[]} entries index entries (entry.publisher = {account, repo_id, repo_owner_id})
 * @param {{records: object[], firstParty: object}} registry loadPublisherRegistry's result
 * @returns {{publishers: Record<string, object>, warnings: string[]}}
 */
export function publishersFor(entries, { records, firstParty }) {
  const idsByAccount = new Map();
  for (const e of entries) {
    const p = e?.publisher;
    if (typeof p?.account !== "string" || canonicalGithubId(Number(p.repo_owner_id)) === null) continue;
    if (!idsByAccount.has(p.account)) idsByAccount.set(p.account, new Set());
    idsByAccount.get(p.account).add(String(p.repo_owner_id));
  }
  const publishers = {};
  const warnings = [];
  for (const account of [...idsByAccount.keys()].sort()) {
    const ids = idsByAccount.get(account);
    if (ids.size !== 1) {
      warnings.push(`publishers: entries under ${account} carry ${ids.size} different owner ids (${[...ids].sort().join(", ")}); no publisher row is written for it`);
      continue;
    }
    const [id] = ids;
    const claiming = records.filter((r) => Object.values(r.doc.owner_ids).some((v) => canonicalGithubId(v) === id));
    if (claiming.length > 1) {
      warnings.push(`publishers: owner id ${id} is claimed by ${claiming.map((r) => r.file).join(" and ")}; no publisher row is written for ${account}`);
      continue;
    }
    if (claiming.length === 0 || !recordGrants(claiming[0].doc, firstParty)) continue;
    const rec = claiming[0].doc;
    publishers[account] = {
      display_name: rec.display_name,
      github_id: Number(id),
      ...(rec.description_text !== undefined ? { description: rec.description_text } : {}),
      tier: rec.tier,
      verified_at: rec.verified_at,
      ...(rec.last_confirmed_at !== undefined ? { last_confirmed_at: rec.last_confirmed_at } : {}),
    };
  }
  return { publishers, warnings };
}
