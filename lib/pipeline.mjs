// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Minice — https://minice.ai
//
// One signing run, end to end, as sign.yml and resign.yml run it:
//
//   1. load the state (`data` branch) and the policy (main);
//   2. accept the candidates ingest produced that the plugins service says it
//      would settle (`signable`, plugins 0144), with schema and state
//      re-checks only; every other candidate is left out and reported;
//   3. validate, record and apply the acts, in order, each confirmation ref
//      once (a re-served act is answered "applied, seq N", never re-applied);
//   4. admit takedowns the bound held earlier, if the window has room;
//   5. sign BOTH documents under one issued_at, self-verify, and write them
//      with the state — or write nothing at all. The withdrawn list is held
//      to the one published last (step 1 reads it from dist/): a security
//      revoke never leaves it without its lift.
//
// Step 5 runs on every call, whether or not anything changed: that is the
// daily re-sign, and it is what makes "every act re-signs both documents"
// true by construction rather than by each act remembering to.

import fs from "node:fs";
import path from "node:path";

import { acceptCandidate, admitPinnedHolds } from "./accept.mjs";
import { ActRefused, actProblems, actsUnaccounted, admitHeld, appliedRefs, applyAct } from "./acts.mjs";
import { buildIndexBody, buildWithdrawnBody, excludedRepoIds, INDEX_SCHEMA, successorProblems, verifyEnvelopeAll, WITHDRAWN_SCHEMA, withdrawnProblems } from "./documents.mjs";
import { loadReserved, validateEntries } from "./schemas.mjs";
import { selectSigners, SignRefused, signBoth, spentLedger } from "./signing.mjs";
import { publicKeyFromBase64, signingDigest } from "./vendor/astra-registry/bot/lib/sign.mjs";
import { KEY_ID, loadTrust, rawKey, verifyingKeys } from "./trust.mjs";
import { publishersFor } from "./publishers.mjs";
import { loadPolicy, loadState, nextActSeq, saveAct, saveState, writeJson } from "./state.mjs";

const HEALTH_KEYS = ["rating_avg", "rating_count", "open_reports_unanswered", "reports_sent", "reports_failed"];

/**
 * The plugins service's counts per entry id (merged §5.2). Integers only:
 * rating_avg in hundredths of a star; reports_* are reports users CHOSE to
 * send. A malformed payload is refused whole rather than half-applied.
 */
export function checkHealth(health) {
  if (!health || typeof health !== "object" || Array.isArray(health)) throw new Error("health is {entry_id: counts}");
  const out = {};
  for (const [id, h] of Object.entries(health)) {
    if (!h || typeof h !== "object") throw new Error(`health.${id} is not an object`);
    const row = {};
    for (const k of HEALTH_KEYS) {
      if (h[k] === undefined) continue;
      if (!Number.isSafeInteger(h[k]) || h[k] < 0) throw new Error(`health.${id}.${k} is not a non-negative integer`);
      row[k] = h[k];
    }
    if (row.rating_avg !== undefined && row.rating_avg > 500) throw new Error(`health.${id}.rating_avg is hundredths of a 5-star scale`);
    out[id] = row;
  }
  return out;
}

/**
 * The withdrawn list this signer published last, which the next one is held
 * to (documents.mjs successorProblems): the signed envelope every run writes
 * to dist/ in the same step as the state. It is in the data directory the
 * run loaded, so nothing is fetched. With it come the state's records of the
 * lifts as this run loaded them: a list's lift does not say whether it
 * lifted a security revoke, or when the signer applied it (acts.mjs
 * actsUnaccounted holds those records to acts/).
 *
 * null on a first run only. A first run is one whose data shows no trace of
 * a signing: no serial floor above 0 and no key recorded as spent
 * (floors.json), no signed index in dist/, no act recorded (acts/), no
 * accepted release (entries.json, which only a run that signed writes), and
 * no lift, held takedown or spent takedown unit (withdrawn.json, which only
 * an act writes). Nothing says so by hand; there is no flag. Losing dist/
 * alone, or dist/ and floors.json, therefore never reads as a first run: a
 * catalogue that ever signed has accepted a release. Rows seeded into
 * withdrawn.json by hand are not a trace: they are signed into the first
 * list, so nothing vanishes.
 *
 * Anything else refuses the run, and is never read as "nothing to compare
 * with": the list is missing after a signing; it cannot be parsed; no key
 * this signer trusts signed it; or it is not the issue last signed. The
 * keys are trust.json's two games kind keys, the keys floors.json records
 * as spent for the list's schema, and the keys floors.json records as
 * having signed the last list (`withdrawn_signers`, written with the floor:
 * a trust.json that names two fresh keys after an emergency re-key does not
 * stop the run that ships a revoke). "Last" is one number written four
 * times in one step (signing.mjs signBoth): the list's serial, the signed
 * index's serial, and floors.json's `withdrawn` and `index`. Any two that
 * differ mean a file is not from the last run, and the run refuses with the
 * four numbers.
 *
 * What this sees, and what it does not. It sees any part of the data
 * directory lost or put back from an older run, unless dist/ (both
 * envelopes), floors.json and the state are ALL put back together; then
 * acts/, the append-only record, still names every security revoke and
 * every lift of one, and actsUnaccounted refuses a state that lost one. It
 * does not see the whole `data` branch (acts/ included) replaced at once,
 * consistently, by an older one or by nothing. GitHub refuses that: the
 * ruleset "data is append-only" (id 26959655: non_fast_forward and deletion
 * on refs/heads/data, no bypass actors) admits only fast-forward pushes,
 * which is all sign.yml and resign.yml make. A rollback of `data` needs an
 * admin to edit that ruleset first.
 *
 * The way back from a refusal is to put the served documents in dist/
 * again, with the floors.json and state of the same commit (README).
 *
 * @param {{dataDir: string, state: object, kindKeys: {current: object, next: object}}} o
 * @returns {{body: object, lifts: object[]} | null}
 */
export function lastWithdrawn({ dataDir, state, kindKeys }) {
  const name = "dist/games-withdrawn.json";
  const indexName = "dist/games-index.json";
  const file = path.join(dataDir, name);
  const indexFile = path.join(dataDir, indexName);
  const refuse = (what) => {
    throw new SignRefused("E_STATE_PREVIOUS", `${what}; refusing to sign a withdrawn list that cannot be compared with the last one published (a security revoke must not leave it without a lift)`);
  };
  const floor = state.floors?.withdrawn ?? 0;
  const indexFloor = state.floors?.index ?? 0;
  if (!fs.existsSync(file)) {
    const traces = [];
    if (floor > 0 || indexFloor > 0) traces.push(`floors.json records signed documents (index ${indexFloor}, withdrawn ${floor})`);
    if (fs.existsSync(indexFile)) traces.push("dist/ holds a signed index");
    if (state.acts.length) traces.push(`${state.acts.length} applied act${state.acts.length > 1 ? "s are" : " is"} recorded`);
    const spent = Object.values(state.floors?.spent ?? {}).flat().length;
    if (spent) traces.push(`floors.json records ${spent} spent key${spent > 1 ? "s" : ""}`);
    if (state.entries.length) traces.push(`entries.json lists ${state.entries.length} accepted release${state.entries.length > 1 ? "s" : ""}`);
    const w = state.withdrawn;
    const kept = [["lift", w.lifts], ["held takedown", w.held], ["spent takedown unit", w.spent]].filter(([, a]) => Array.isArray(a) && a.length);
    if (kept.length) traces.push(`withdrawn.json keeps ${kept.map(([what, a]) => `${a.length} ${what}${a.length > 1 ? "s" : ""}`).join(", ")}`);
    if (traces.length) refuse(`${name} is missing, and this is not a first run: ${traces.join(", ")}`);
    return null;
  }
  const read = (f, n) => {
    try {
      return JSON.parse(fs.readFileSync(f, "utf8"));
    } catch (e) {
      return refuse(`${n} cannot be read (${e.message})`);
    }
  };
  const envelope = read(file, name);
  const signers = state.floors?.withdrawn_signers;
  const isSigner = (k) => k !== null && typeof k === "object" && !Array.isArray(k) && Object.keys(k).sort().join(",") === "key_id,public_key"
    && typeof k.key_id === "string" && KEY_ID.test(k.key_id) && rawKey(k.public_key) !== null;
  // absent: a floors.json from before this record (one run reads without it, and writes it)
  if (signers !== undefined && !(Array.isArray(signers) && signers.length > 0 && signers.every(isSigner))) {
    refuse(`floors.json withdrawn_signers is ${JSON.stringify(signers)}, not a non-empty list of {key_id, public_key}`);
  }
  const keys = [
    ...verifyingKeys(kindKeys),
    ...spentLedger(state.floors)[WITHDRAWN_SCHEMA].filter((k) => k.public_key !== null).map((k) => ({ key_id: k.key_id, publicKey: publicKeyFromBase64(k.public_key) })),
    ...(signers ?? []).map((k) => ({ key_id: k.key_id, publicKey: publicKeyFromBase64(k.public_key) })),
  ];
  const v = verifyEnvelopeAll(envelope, WITHDRAWN_SCHEMA, keys);
  if (!v.ok) refuse(`${name} does not verify: ${v.reason} (trusted: ${[...new Set(keys.map((k) => k.key_id))].join(", ")}; it names ${v.offered.join(", ") || "no key"})`);
  const body = envelope.signed;
  if (!Array.isArray(body?.rows) || !(body.lifts === undefined || Array.isArray(body.lifts))) refuse(`${name} is signed and is not a withdrawn list (no rows)`);
  if (body.serial !== floor) refuse(`${name} is serial ${body.serial} and floors.json says the last list signed is ${floor}: one of the two is not from the last run`);
  // the index is signed in the same step, under the same serial: a list,
  // floors.json and state put back together from an older run leave it ahead
  if (!fs.existsSync(indexFile)) refuse(`${indexName} is missing beside ${name}: the two are written in one step`);
  const indexSerial = read(indexFile, indexName)?.signed?.serial;
  if (indexSerial !== indexFloor || indexFloor !== floor) {
    refuse(`${indexName} is serial ${JSON.stringify(indexSerial ?? null)}, floors.json says index ${indexFloor} and withdrawn ${floor}, and ${name} is serial ${body.serial}: signed in one step, they are one number, so a file is not from the last run`);
  }
  return { body, lifts: structuredClone(state.withdrawn.lifts ?? []) };
}

/**
 * The withdrawn list's rules that hold over `before` and no longer over
 * `after`: its own (documents.mjs withdrawnProblems: a lift beside its row,
 * two acts' rows in one second, an entry_id no client can read) and what it
 * owes the list published last (successorProblems: a security revoke gone
 * without its lift). A problem the state already had is not this act's.
 *
 * @param {object} before
 * @param {object} after
 * @param {number} now
 * @param {{body: object, lifts: object[]} | null} previous lastWithdrawn; null when no list was ever published
 */
export function listProblemsIntroduced(before, after, now, previous) {
  const problems = (s) => {
    const body = buildWithdrawnBody({ state: s, issuedAt: now, keyId: "games-current" });
    return [...withdrawnProblems(body), ...successorProblems(previous, body, now)];
  };
  const had = new Set(problems(before));
  return problems(after).filter((p) => !had.has(p));
}

/**
 * Why the two documents of this state cannot be built or put in canonical
 * form, which is what signing does first; null when they can. The canonical
 * form refuses what JSON cannot carry alike everywhere: a number past 2^53,
 * a string with half a surrogate pair. Both can arrive in an act (a date, a
 * reason_text, a row's name), and neither is seen before the bytes are made.
 */
export function unsignable(state, { now, seedLoaders, members, excluded = null }) {
  try {
    const keyId = "games-current";
    signingDigest(INDEX_SCHEMA, buildIndexBody({ state, seedLoaders, issuedAt: now, keyId, members, excluded }));
    signingDigest(WITHDRAWN_SCHEMA, buildWithdrawnBody({ state, issuedAt: now, keyId }));
    return null;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}

/**
 * One act on a copy of the state: the copy and the act's summary, or why
 * the act is refused. Everything signing would stop on because of THIS act
 * is found here, where it costs one refused act and not the run: applying
 * it throws (ActRefused: no second free for its row; or anything else), the
 * withdrawn list would break its own rules, or the documents could no
 * longer be built and canonicalised. A state that already could not be
 * signed is not this act's doing: the act is applied and the run stops at
 * signing, as it would have without it, so the service serves the act again.
 */
export function tryAct(act, state, { now, reserved, seedLoaders, members, previous, firstParty = null, excluded = null }) {
  const trial = structuredClone(state);
  let summary;
  try {
    summary = applyAct(act, trial, { now, reserved, firstParty });
  } catch (e) {
    return { problems: [e instanceof ActRefused ? e.message : `applied to a copy of the state, this act stopped the signer: ${e instanceof Error ? e.message : String(e)}`] };
  }
  // The documents first: building them is what the list's rules read, so a
  // state they cannot be built from is found here, inside the catch.
  const cannot = unsignable(trial, { now, seedLoaders, members, excluded });
  if (cannot !== null && unsignable(state, { now, seedLoaders, members, excluded }) === null) {
    return { problems: [`applied, this act would leave documents that cannot be signed: ${cannot}`] };
  }
  const broke = listProblemsIntroduced(state, trial, now, previous);
  if (broke.length) return { problems: broke.map((b) => `applied, this act would leave a withdrawn list the signer refuses to sign: ${b}`) };
  return { state: trial, summary };
}

/**
 * THE SIGN GATE (plugins 0144, bead minice-71s). The service's `signable` is
 * the leases whose candidate it would settle as signed NOW: recorded under
 * a lease that was live when ingest reported it, the release not moved
 * since, its art cleared by the CSAM scan, its author standing. A candidate
 * whose request.lease_id is not in it -- its lease ended under it (an added
 * scanner, the 30 minutes), its art was un-cleared since, its release was
 * refused or re-leased -- is LEFT OUT: not accepted, not in accepted[], so
 * nothing settles it and nothing in `data` moves for it.
 *
 * `signable` null (absent from the work answer, or malformed: see
 * lib/service.mjs checkSignable) admits NO candidate. That is the compiled
 * default, the refusing answer: a caller that forgets to pass it signs
 * nothing new, never everything.
 * @param {object[]} candidates
 * @param {string[]|null} signable
 * @returns {{admitted: object[], leftOut: {lease_id: string|null, reason: string}[]}}
 */
export function gateCandidates(candidates, signable = null) {
  const allowed = Array.isArray(signable) ? new Set(signable.filter((l) => typeof l === "string")) : null;
  const admitted = [];
  const leftOut = [];
  const taken = new Set();
  for (const c of candidates) {
    const lease = typeof c?.request?.lease_id === "string" ? c.request.lease_id : null;
    // ONE candidate per lease: a lease is one ingest, and the service settles it once. A second artifact
    // naming the same lease (a re-uploaded or forged one) is left out, never signed beside the first.
    if (allowed !== null && lease !== null && allowed.has(lease) && !taken.has(lease)) {
      taken.add(lease);
      admitted.push(c);
      continue;
    }
    if (lease !== null && taken.has(lease)) {
      leftOut.push({ lease_id: lease, reason: "duplicate lease: another candidate of this run already names it, and only the first is signed" });
      continue;
    }
    leftOut.push({
      lease_id: lease,
      reason: allowed === null
        ? "the plugins service named no signable list (an older service, or a malformed answer): no new candidate is signed"
        : "not signable: the plugins service would not settle this lease (it ended under ingest, the art is no longer cleared, the release moved, or it is settled)",
    });
  }
  return { admitted, leftOut };
}

/**
 * @param {{dataDir: string, root: string, env: object, now: number, trustFile: string, roots?: object,
 *          candidates?: object[], signable?: string[]|null, acts?: object[], health?: object, members?: object}} o
 *   `signable` is the service's word (gateCandidates); absent or null admits no candidate.
 *   `roots` is for tests only: production verifies trust.json under the compiled roots.
 * @returns {{accepted: object[], leftOut: {lease_id, reason}[], acts: object[], duplicateActs: {ref, type, seq}[], admitted: object[], issuedAt: number, keyId: string,
 *            refusedActs: {ref, type, problems}[]}}
 *   keyId is the primary signer's key id (comma-separated if the schemas' differ): the
 *   sign-result's `key_id`, which the service bounds to 64 bytes. signedBy names every
 *   key that signed, per schema, the primary first. warnings: things that signed but
 *   need a person (signing.mjs droppedCoSigners).
 *   An act whose confirmation ref is already recorded is a duplicate: not
 *   applied again, and answered with the seq it was applied under.
 */
/**
 * The first-party repositories as bindings.json rows, so the plugins service
 * polls them. The service learns which repositories to poll only from
 * bindings.json on `data` (its mirror, games_binding_mirror_v2), and it reads
 * a row with no token line as first party. Ingest never binds a first-party
 * repository (lib/accept.mjs), so without these rows no first-party release
 * was ever leased, and the games index stayed empty.
 *
 * The rows are derived from first-party.json on every run, marked
 * `first_party: true` (a member the service ignores): a repository added
 * there gets its row, a changed owner id or publisher rewrites it, and a
 * repository taken out of first-party.json loses the row this function wrote.
 * A row is never rewritten while it already says the same, so `bound_at`
 * stays the time the service first saw it. Returns the repository ids whose
 * row changed.
 */
export function syncFirstPartyBindings(state, firstParty, now) {
  const changed = [];
  const account = firstParty?.publisher_account;
  const repos = Array.isArray(firstParty?.repos) ? firstParty.repos : [];
  const ids = new Set();
  for (const r of repos) {
    const repoId = Number(r.repository_id);
    const ownerId = Number(r.repository_owner_id);
    if (!Number.isSafeInteger(repoId) || repoId < 1 || !Number.isSafeInteger(ownerId) || ownerId < 1 || typeof account !== "string" || account === "") continue;
    const key = String(repoId);
    ids.add(key);
    const row = state.bindings[key];
    if (row && row.first_party === true && row.account === account && Number(row.repo_id) === repoId && Number(row.repo_owner_id) === ownerId && row.binding_token === null) continue;
    state.bindings[key] = { account, repo_id: repoId, repo_owner_id: ownerId, binding_token: null, bound_at: now, first_party: true };
    changed.push(repoId);
  }
  for (const [key, row] of Object.entries(state.bindings)) {
    if (row?.first_party === true && !ids.has(key)) {
      delete state.bindings[key];
      changed.push(Number(key));
    }
  }
  return changed;
}

export function runSign({ dataDir, root, env, now, trustFile, roots, candidates: all = [], signable = null, acts = [], health, members, publisherRegistry = null }) {
  const policy = loadPolicy(root);
  // a malformed excluded.json ends the run here, before any act or candidate moves the state
  excludedRepoIds(policy.excluded);
  let state = loadState(dataDir);
  const reserved = loadReserved();
  // Refuse to sign before touching anything: a trust.json that does not
  // verify under the compiled roots or carries no games kind keys, no key, a
  // spent key, or a key trust.json does not authorise ends the run with the
  // state unchanged.
  const { kindKeys } = loadTrust({ file: trustFile, now, ...(roots ? { roots } : {}) });
  // documents beside no floors.json: the floors and the spent ledger were lost,
  // and reading that as "nothing signed, nothing spent" would let a spent key
  // sign alone again (signing.mjs spentLedger refuses the other ways to lose it)
  if (fs.existsSync(path.join(dataDir, "dist", "games-index.json")) && !fs.existsSync(path.join(dataDir, "floors.json"))) {
    throw new SignRefused("E_STATE_SPENT", "dist/ holds signed documents and floors.json is missing; refusing to guess which keys are spent");
  }
  // the signers per document schema, by each seed's role in trust.json: a key
  // is spent per schema, and a spent key only ever co-signs (signing.mjs)
  const signers = selectSigners({ env, floors: state.floors, kindKeys, now });
  // the list published last, before anything in the state moves
  const previous = lastWithdrawn({ dataDir, state, kindKeys });
  // and the state against acts/, the record no run rewrites: a state put back
  // with dist/ and floors.json from an older run agrees with them, not with it
  const unaccounted = actsUnaccounted(state, now);
  if (unaccounted.length) throw new SignRefused("E_STATE_ACTS", `${unaccounted.join("; ")}; refusing to sign from a state that lost what acts/ records (put back the state of the last commit of data)`);

  if (health !== undefined) state.health = checkHealth(health);
  const { admitted: candidates, leftOut } = gateCandidates(all, signable);
  // one schemalite process for every candidate's entry
  const withEntry = candidates.filter((c) => c?.entry);
  const shapes = new Map(validateEntries(withEntry.map((c) => c.entry)).map((r, i) => [withEntry[i], r]));
  const accepted = candidates.map((c) => ({ request: c?.request ?? null, ...acceptCandidate(c, state, { reserved, now, shape: shapes.get(c) ?? null, firstParty: policy.firstParty }) }));

  const applied = [];
  const refusedActs = [];
  const duplicateActs = [];
  let seq = nextActSeq(dataDir);
  const records = [];
  // by confirmation ref: what data already records, and what this run applies
  const done = appliedRefs(state.acts);
  for (const act of acts) {
    const ref = typeof act?.confirmation?.ref === "string" ? act.confirmation.ref : null;
    if (ref !== null && done.has(ref)) {
      duplicateActs.push({ ref, type: act?.type ?? null, seq: done.get(ref) });
      continue;
    }
    const problems = actProblems(act, state, { now });
    if (problems.length) {
      refusedActs.push({ ref, type: act?.type ?? null, problems });
      continue;
    }
    // Applied to a copy first. An act that leaves a withdrawn list this
    // signer would refuse to sign must be REFUSED, with the reason, and the
    // run go on without it: applied and then failing the run's own
    // verification, it ends the run with no report, the service serves the
    // act again, and no act is signed after it until somebody removes it.
    const tried = tryAct(act, state, { now, reserved, seedLoaders: policy.loaders, members, previous, firstParty: policy.firstParty, excluded: policy.excluded });
    if (tried.problems) {
      refusedActs.push({ ref, type: act?.type ?? null, problems: tried.problems });
      continue;
    }
    state = tried.state;
    const summary = tried.summary;
    const record = { ...act, seq, applied_at: now, summary };
    records.push(record);
    applied.push(record);
    done.set(ref, seq);
    seq += 1;
  }

  // holds that waited only for a pin that has since merged, before the index is signed
  const pinned = admitPinnedHolds(state, { reserved, now, firstParty: policy.firstParty, verify: (before, after) => {
    const cannot = unsignable(after, { now, seedLoaders: policy.loaders, members, excluded: policy.excluded });
    if (cannot !== null && unsignable(before, { now, seedLoaders: policy.loaders, members, excluded: policy.excluded }) === null) return `applied, it would leave documents that cannot be signed: ${cannot}`;
    // a row naming no entry_id is ambiguous once its repository hosts a second entry (R43): that needs the index body
    const crossed = (st) => withdrawnProblems(buildWithdrawnBody({ state: st, issuedAt: now, keyId: "games-current" }), buildIndexBody({ state: st, seedLoaders: policy.loaders, issuedAt: now, keyId: "games-current", members, excluded: policy.excluded }));
    const had = new Set(crossed(before));
    const broke = [...listProblemsIntroduced(before, after, now, previous), ...crossed(after).filter((x) => !had.has(x))];
    return broke.length ? `applied, it would leave a withdrawn list the signer refuses to sign: ${broke.join("; ")}` : null;
  } });
  state = pinned.state;
  const admitted = admitHeld(state, now);
  const firstPartyBound = syncFirstPartyBindings(state, policy.firstParty, now);
  const signed = signBoth({ state, seedLoaders: policy.loaders, signers, kindKeys, now, previous, members, excluded: policy.excluded, publisherRegistry });
  // what the registry gave but could not be written as a row (two ids under one login, two records on one id)
  const publisherWarnings = publisherRegistry ? publishersFor(signed.index.signed.entries, publisherRegistry).warnings : [];

  state.floors = signed.floors;
  saveState(dataDir, state);
  for (const r of records) saveAct(dataDir, r);
  writeJson(path.join(dataDir, "dist", "games-index.json"), signed.index);
  writeJson(path.join(dataDir, "dist", "games-withdrawn.json"), signed.withdrawn);
  return { accepted, leftOut, acts: applied, duplicateActs, admitted, issuedAt: signed.issuedAt, keyId: [...new Set(Object.values(signers).map((s) => s.key_id))].join(","),
    signedBy: signed.signedBy, firstPartyBound, pinnedHoldsAdmitted: pinned.admitted,
    warnings: [...new Set([...Object.values(signers).flatMap((s) => s.warnings ?? []), ...pinned.warnings, ...publisherWarnings])], refusedActs };
}
