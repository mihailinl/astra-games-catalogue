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
// The registry's generator does not read the clock for expiry (sources.mjs:432;
// a check there fails loudly instead). Here a signer cannot stop and wait for a
// person, so a record past its `expires_at` (schema/publisher-v1.json: "dropped
// from the index") simply gives no row.
//
// What differs, because a games entry carries a NUMERIC owner id and a plugin
// listing only a login: the join is by id, and then the login must agree too
// (publisherFor's TRUST-25 reading). An entry's `publisher.repo_owner_id` must
// equal the id a record gives, through `owner_ids`, to `owner` or a `covers`
// login (ownerIdOf, never another key), and that login must be the entry's
// `publisher.account`, case-insensitively.
//
// NOTHING HERE MAY STOP A SIGN. The index expires on clients in 7 days, so a
// record nobody can read must cost one account's badge, never the run: every
// failure is a problem line (bin prints it as an error annotation) and the
// index is signed without what could not be trusted.

import fs from "node:fs";
import path from "node:path";

import { validateMany } from "./schemas.mjs";
import { canonicalGithubId, firstPartyClaimProblems, isFirstPartyRecord, loadFirstParty } from "./vendor/astra-registry/tools/lib/first-party.mjs";

export const PUBLISHER_SCHEMA = "astra.registry.publisher/1";
export const PUBLISHER_SCHEMA_ID = "publisher-v1";

/** The record's owner_ids entry for `login`: exactly one case-insensitive key, canonical id, else null (build-index.mjs ownerIdOf). */
export function ownerIdOf(doc, login) {
  const ids = doc?.owner_ids;
  if (ids === null || typeof ids !== "object" || Array.isArray(ids) || typeof login !== "string") return null;
  const keys = Object.keys(ids).filter((k) => k.toLowerCase() === login.toLowerCase());
  return keys.length === 1 ? canonicalGithubId(ids[keys[0]]) : null;
}


/**
 * `<registry root>/publishers/*.json` and `<registry root>/policy/first-party.json`
 * as the signer needs them. Never throws: what cannot be used is left out and
 * named in `problems`. A directory or a policy that cannot be read leaves no
 * records at all (the astra_team tier hangs on the policy), so the index goes out
 * with no `publishers` member.
 *
 * @returns {{records: {file: string, doc: object}[], firstParty: {ids: Set<string>, logins: Map<string, string>}, problems: string[]}}
 */
export function loadPublisherRegistry(publishersDir) {
  const none = (problem) => ({ records: [], firstParty: { ids: new Set(), logins: new Map() }, problems: [problem] });
  let entries;
  try {
    entries = fs.readdirSync(publishersDir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  } catch (e) {
    return none(`publishers: ${publishersDir} cannot be read (${e.message}); the index is signed with no publishers member`);
  }
  const firstParty = loadFirstParty(path.dirname(path.resolve(publishersDir)));
  if (firstParty.missing) return none("publishers: policy/first-party.json is missing beside publishers/; the index is signed with no publishers member");
  if (firstParty.problems.length) return none(`publishers: policy/first-party.json is not usable (${firstParty.problems.join("; ")}); the index is signed with no publishers member`);

  const problems = [];
  const parsed = [];
  for (const ent of entries) {
    const rel = `publishers/${ent.name}`;
    if (ent.isSymbolicLink()) { problems.push(`publishers: ${rel} is a symlink and is left out`); continue; }
    if (!ent.isFile() || !ent.name.endsWith(".json")) continue;
    try {
      parsed.push({ file: rel, stem: ent.name.slice(0, -".json".length), doc: JSON.parse(fs.readFileSync(path.join(publishersDir, ent.name), "utf8")) });
    } catch (e) {
      problems.push(`publishers: ${rel} is not readable JSON (${e.message}) and is left out`);
    }
  }
  // the registry's own schema, through the vendored validator: one process for every record
  // A validator that cannot run (a record too deep for it, python3 missing) means no badges, never a run that fails.
  let verdicts;
  try {
    verdicts = validateMany(parsed.map((r) => ({ schema: PUBLISHER_SCHEMA_ID, doc: r.doc })));
  } catch (e) {
    return none(`publishers: the records could not be validated (${String(e.message).split("\n")[0]}); the index is signed with no publishers member`);
  }
  const records = [];
  const claimed = new Map(); // lowercased login -> file
  parsed.forEach((r, i) => {
    const { file, stem, doc } = r;
    if (!verdicts[i].ok) { problems.push(`publishers: ${file} does not match publisher-v1.json (${verdicts[i].error}) and is left out`); return; }
    if (doc.owner.toLowerCase() !== stem.toLowerCase()) { problems.push(`publishers: ${file} names owner ${doc.owner}, not its file name, and is left out`); return; }
    const claims = [doc.owner, ...(doc.covers ?? [])].map((c) => c.toLowerCase());
    const taken = claims.find((c) => claimed.has(c));
    if (taken !== undefined) { problems.push(`publishers: ${file} claims ${taken}, which ${claimed.get(taken)} already claims, and is left out`); return; }
    for (const c of claims) claimed.set(c, file);
    // an owner_ids key that is neither owner nor a covers login is not read (the registry's validator refuses it)
    const stray = Object.keys(doc.owner_ids ?? {}).filter((k) => !claims.includes(k.toLowerCase()));
    if (stray.length) problems.push(`publishers: ${file} names ${stray.join(", ")} in owner_ids, which is not its owner or a covers login; those ids give no row`);
    records.push({ file, doc });
  });
  return { records, firstParty, problems };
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

/** The logins a record speaks for that have a usable id in owner_ids: [{login, id}]. Never any other key. */
function idsOf(doc) {
  return [doc.owner, ...(doc.covers ?? [])]
    .map((login) => ({ login, id: ownerIdOf(doc, login) }))
    .filter((x) => x.id !== null);
}

/**
 * `signed.publishers` for these entries, and the warnings a person should read.
 *
 * Per distinct entry.publisher.account: the ids its entries carry must be one;
 * the records speaking for that id (through owner or covers) must be one; the
 * login that record gives the id to must be the account, case-insensitively; and
 * the record must not be past its `expires_at`. Two ids under one login, or two
 * records on one id, give no row for that key and a warning, because a row is
 * keyed by login but means one account. No record: no row, no warning.
 *
 * @param {object[]} entries index entries (entry.publisher = {account, repo_id, repo_owner_id})
 * @param {{records: object[], firstParty: object}} registry loadPublisherRegistry's result
 * @param {{today?: string}} [opts] YYYY-MM-DD, the day expiry is read against
 * @returns {{publishers: Record<string, object>, warnings: string[]}}
 */
export function publishersFor(entries, { records, firstParty }, { today = new Date().toISOString().slice(0, 10) } = {}) {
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
    const claiming = records.filter((r) => idsOf(r.doc).some((x) => x.id === id));
    if (claiming.length > 1) {
      warnings.push(`publishers: owner id ${id} is claimed by ${claiming.map((r) => r.file).join(" and ")}; no publisher row is written for ${account}`);
      continue;
    }
    if (claiming.length === 0) continue;
    const rec = claiming[0].doc;
    // the login that holds the id in the record is the one the entry is published under
    if (!idsOf(rec).some((x) => x.id === id && x.login.toLowerCase() === account.toLowerCase())) continue;
    if (!recordGrants(rec, firstParty)) continue;
    if (typeof rec.expires_at === "string" && rec.expires_at < today) continue;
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
