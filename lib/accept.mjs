// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Minice — https://minice.ai
//
// The sign side of a candidate: what the signing job does with ingest's
// output before a key touches it.
//
// A§5.1: sign.yml "re-validates schema only, never parses a zip". It also
// re-runs the checks that depend on the catalogue's STATE, because the state
// can move between an ingest and its sign — two foundations claiming one new
// engine code can both pass ingest against a state where neither owns it,
// and only the first to be signed may win. Nothing here trusts the
// candidate's own verdict beyond "accept" or "hold": a candidate is data
// from a job that read a stranger's release.

import { CANDIDATE_SCHEMA } from "./ingest.mjs";
import { versionsOf } from "./model.mjs";
import { firstPartyPinOf, firstPartyRepo } from "./provenance.mjs";
import { descriptorCodes, engineCodeFindings, foldCode, idFindings, identityOf, sameIdentity } from "./rules.mjs";
import { validateEntries } from "./schemas.mjs";

export function holdIdOf(c) {
  return `${c.request.repo_id}@${c.request.tag}`;
}

/**
 * @returns {{result: "listed"|"prerelease"|"held"|"refused"|"skipped", reason: string}}
 */
export function acceptCandidate(candidate, state, { reserved, now, releasedBy = null, rebinding = false, shape = null, firstParty = null }) {
  if (candidate?.schema !== CANDIDATE_SCHEMA) return { result: "refused", reason: `not an ${CANDIDATE_SCHEMA} document` };
  if (candidate.verdict !== "accept" && candidate.verdict !== "hold") {
    return { result: "skipped", reason: `ingest's verdict is ${candidate.verdict}` };
  }
  const { entry, meta } = candidate;
  if (!entry || !meta) return { result: "refused", reason: "the candidate carries no entry" };
  const checked = shape ?? validateEntries([entry])[0];
  if (!checked.ok) return { result: "refused", reason: `games-index-v1.schema.json: ${checked.error}` };
  // The verdict is the candidate's word; its findings say whether that word
  // can be true. A wait (an unconfirmed part, an unanswered read) or a
  // refusal among them is never listed, whatever `verdict` claims.
  const blocking = (candidate.findings ?? []).map((f) => String(f?.code ?? "")).filter((c) => /^(E|W)_/.test(c));
  if (blocking.length) return { result: "refused", reason: `the candidate says ${candidate.verdict} over ${[...new Set(blocking)].join(", ")}` };
  // The rights gate's second half (lane C design §1.6): a listed part was
  // confirmed under a text, and the entry says which.
  if ((entry.content ?? []).length && !Object.keys(entry.content_confirmed ?? {}).length) {
    return { result: "refused", reason: `${entry.id} ${entry.version} carries content parts and no content_confirmed` };
  }

  // The manifest id is what the engine keys an install by, and what the id
  // rule judges: a candidate without one cannot be judged, so it is not listed.
  if (typeof meta.manifest_id !== "string" || !meta.manifest_id) return { result: "refused", reason: `${entry.id} ${entry.version}: the candidate carries no manifest id` };

  // ingest refuses a release for a game moderators refused; the refusal can land between an ingest and its sign or release
  const game = entry.target?.store === "steam" ? (state.moderation?.games ?? []).find((g) => g.store === "steam" && Number(g.id) === Number(entry.target.id)) : null;
  if (game?.refuse) return { result: "refused", reason: `E_GAME_REFUSED: steam ${entry.target.id}: ${game.refuse.reason}` };

  const repoKey = String(entry.source.repo_id);
  const identity = identityOf(entry.publisher);
  const problems = [];
  if (versionsOf(state.entries, entry.id).some((e) => e.entry.version === entry.version)) problems.push(`${entry.id} ${entry.version} is already in the catalogue`);
  // After a person accepted a change of hands, the listing's older versions
  // still carry the previous identity of the SAME repository: that is the
  // listing moving, not another publisher's id.
  const others = rebinding ? state.entries.filter((e) => Number(e.entry.source.repo_id) !== Number(entry.source.repo_id)) : state.entries;
  problems.push(...idFindings({ entryId: entry.id, manifestId: meta.manifest_id, identity, entries: others, firstParty }).map((f) => f.message));
  const codes = entry.descriptor ? descriptorCodes(entry.descriptor) : [];
  problems.push(...engineCodeFindings({ codes, identity, engineCodes: state.engineCodes, reserved }).map((f) => f.message));
  if (problems.length) return { result: "refused", reason: problems.join("; ") };

  const bound = state.bindings[repoKey] ?? null;
  const bindingMoved = bound && !meta.first_party && !sameIdentity(bound, identity);
  if (candidate.verdict === "hold" || bindingMoved) {
    const hold_id = holdIdOf(candidate);
    state.holds = state.holds.filter((h) => h.hold_id !== hold_id);
    const codesHeld = candidate.findings.filter((f) => /^(H_|R_)/.test(f.code)).map((f) => f.code);
    state.holds.push({ hold_id, codes: bindingMoved && !codesHeld.length ? ["R_BINDING_CHANGED"] : codesHeld, candidate, at: now });
    return { result: "held", reason: `held for a person: ${codesHeld.join(", ") || "R_BINDING_CHANGED"}` };
  }

  // A release held earlier and accepted now (a pin added after
  // H_FIRST_PARTY_UNPINNED, a lease re-run after the change of hands was
  // settled) leaves no hold behind: a stale hold would sit in the moderators'
  // queue, and releasing it later would try to list the version twice.
  const holdId = holdIdOf(candidate);
  state.holds = state.holds.filter((h) => h.hold_id !== holdId);
  if (!bound && !meta.first_party) {
    state.bindings[repoKey] = { ...identity, binding_token: meta.binding?.binding_token ?? null, bound_at: now };
  }
  for (const c of codes) {
    if (!Object.keys(state.engineCodes).some((k) => foldCode(k) === foldCode(c))) state.engineCodes[c] = identity;
  }
  const status = meta.status === "prerelease" ? "prerelease" : "listed";
  state.entries.push({
    entry,
    meta: {
      status,
      first_party: meta.first_party === true,
      manifest_id: meta.manifest_id,
      released_at: meta.released_at,
      accepted_at: now,
      files: meta.files ?? {},
      online: meta.online ?? [],
      probe: meta.probe ?? null,
      ...(releasedBy ? { released_by: releasedBy } : {}),
    },
  });
  return { result: status, reason: status === "prerelease" ? "first-party prerelease: listed once promoted" : "listed" };
}

/**
 * A held candidate accepted as a person, or the pin rule, settled it: the
 * hold's own findings are lifted, the verdict is "accept", and it goes
 * through acceptCandidate like a fresh one. `prepare` may change the copy
 * first (the act rebinds the publisher; the pin path touches nothing).
 */
export function acceptHeldCandidate(held, state, { reserved, now, releasedBy, firstParty, rebinding = false, prepare = null }) {
  const c = structuredClone(held);
  if (prepare) prepare(c);
  c.verdict = "accept";
  c.findings = c.findings.filter((f) => !/^(H_|R_)/.test(f.code));
  return acceptCandidate(c, state, { reserved, now, releasedBy, rebinding, firstParty });
}

export const FIRST_PARTY_PIN_RELEASER = "first-party-pin";

/**
 * Settle the holds a first-party release got only because its digest pin had
 * not merged yet (H_FIRST_PARTY_UNPINNED, and nothing else). The service never
 * leases a held release again, so once the pin lands the signer admits it
 * itself: only when a REAL pin row names this repository, tag and asset with
 * exactly the held bytes' SHA-256 (require_pin:false is not a pin), and the
 * repository is a first-party.json row by id AND owner id.
 *
 * Each admission is tried on a copy of the state: `verify(before, after)`
 * returns why the documents of the copy could not be signed, or null. A hold
 * that disagrees with its pin, is refused by acceptCandidate, or fails the
 * trial stays held and the reason is a warning; it never stops the run.
 * @returns {{state: object, admitted: {hold_id: string, result: string, reason: string}[], warnings: string[]}}
 */
export function admitPinnedHolds(state, { reserved, now, firstParty, verify = () => null }) {
  const admitted = [];
  const warnings = [];
  for (const h of [...state.holds]) {
    const c = h.candidate;
    if (!(h.codes?.length === 1 && h.codes[0] === "H_FIRST_PARTY_UNPINNED")) continue;
    if (c?.meta?.first_party !== true) continue;
    const src = c.entry?.source;
    const row = src ? firstPartyRepo(firstParty, src.repo_id) : null;
    if (!row || Number(row.repository_owner_id) !== Number(src.repo_owner_id)) continue;
    const { pinned, findings } = firstPartyPinOf({ firstParty, repoId: src.repo_id, tag: src.release_tag, asset: src.asset, sha256: String(src.sha256).toLowerCase() });
    if (!pinned) continue;
    if (findings.length) {
      warnings.push(`${h.hold_id} stays held: ${findings.map((f) => f.message).join("; ")}`);
      continue;
    }
    const trial = structuredClone(state);
    let r;
    let problem = null;
    try {
      r = acceptHeldCandidate(c, trial, { reserved, now, releasedBy: FIRST_PARTY_PIN_RELEASER, firstParty });
      if (r.result === "listed" || r.result === "prerelease") problem = verify(state, trial);
    } catch (e) {
      problem = `applied to a copy of the state, this admission stopped the signer: ${e instanceof Error ? e.message : String(e)}`;
    }
    if (problem !== null) warnings.push(`${h.hold_id} stays held: ${problem}`);
    else if (r.result !== "listed" && r.result !== "prerelease") warnings.push(`${h.hold_id} stays held: ${r.reason}`);
    else {
      state = trial;
      admitted.push({ hold_id: h.hold_id, result: r.result, reason: r.reason });
    }
  }
  return { state, admitted, warnings };
}
