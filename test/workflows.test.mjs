// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Minice — https://minice.ai
//
// The workflows, read as text and held to the rules of A§5.1 and the lane
// brief, so a later edit that breaks one fails the build:
//
//   - the ingest job holds NO secret: no `secrets.`, no environment, no write
//     permission, no push;
//   - the pull model (lane C design §1.9): no workflow takes
//     repository_dispatch, and the secret-less `games-service` environment is
//     entered only by the `work` and `report` jobs, never beside a secret;
//   - the signing secrets are named only in sign.yml and resign.yml, only
//     inside the job that declares `environment: publish-games`;
//   - every action is pinned by the commit in .github/action-pins.json (the
//     PEELED commit of its tag);
//   - deny-by-default permissions at the top, a minimal set per job;
//   - no `${{ … }}` expression inside any `run:` script — values reach a
//     script through `env:`, so nothing a dispatcher, a fork or a release
//     author wrote can become shell.
//   - `data` is pushed ONLY by bin/push-data.sh with the write deploy key
//     (GAMES_DATA_DEPLOY_KEY, publish-games): no job writes with GITHUB_TOKEN
//     and no checkout keeps that token on disk.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { ROOT } from "./helpers.mjs";

const DIR = path.join(ROOT, ".github", "workflows");
const PINS = JSON.parse(fs.readFileSync(path.join(ROOT, ".github", "action-pins.json"), "utf8"));
const files = fs.readdirSync(DIR).filter((f) => f.endsWith(".yml"));
const read = (f) => fs.readFileSync(path.join(DIR, f), "utf8");
const SIGNING = ["GAMES_SIGNING_KEY_CURRENT", "GAMES_SIGNING_KEY_NEXT"];

const indentOf = (l) => l.length - l.trimStart().length;
const code = (l) => l.replace(/\s+#.*$/, "");

/** The jobs of a workflow: {name: lines[]}, by the two-space keys under `jobs:`. */
function jobs(text) {
  const lines = text.split("\n");
  const start = lines.findIndex((l) => l === "jobs:");
  const out = {};
  let cur = null;
  for (const l of lines.slice(start + 1)) {
    const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(l);
    if (m) {
      cur = m[1];
      out[cur] = [];
    } else if (cur) out[cur].push(l);
  }
  return out;
}

/** `permissions:` of one job, as {scope: level}. */
function jobPermissions(lines) {
  const i = lines.findIndex((l) => /^ {4}permissions:/.test(l));
  if (i < 0) return null;
  const inline = /^ {4}permissions:\s*(\{.*\})\s*$/.exec(code(lines[i]));
  if (inline) return inline[1] === "{}" ? {} : { inline: inline[1] };
  const out = {};
  for (const l of lines.slice(i + 1)) {
    if (indentOf(l) <= 4 && l.trim()) break;
    const m = /^\s+([a-z-]+):\s*([a-z]+)/.exec(code(l));
    if (m) out[m[1]] = m[2];
  }
  return out;
}

/** Every `run:` script's lines. */
function runScripts(text) {
  const lines = text.split("\n");
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)(?:- )?run:\s*(.*)$/.exec(lines[i]);
    if (!m) continue;
    const keyIndent = m[1].length;
    if (m[2] === "|" || m[2] === ">" || m[2] === "|-" || m[2] === ">-") {
      const block = [];
      for (let j = i + 1; j < lines.length && (lines[j].trim() === "" || indentOf(lines[j]) > keyIndent); j++) block.push(lines[j]);
      out.push(block.join("\n"));
    } else out.push(m[2]);
  }
  return out;
}

test("the four A§5.1 workflows exist, plus ci", () => {
  assert.deepEqual(files.sort(), ["ci.yml", "ingest.yml", "promote.yml", "resign.yml", "sign.yml"]);
});

test("ingest.yml holds no secret at all and cannot write; the ingest job enters no environment and can only read", () => {
  const t = read("ingest.yml");
  const body = t.split("\n").filter((l) => !l.trimStart().startsWith("#")).join("\n");
  assert.doesNotMatch(body, /secrets\./, "ingest.yml references a secret");
  for (const s of SIGNING) assert.ok(!body.includes(s), `ingest.yml names ${s}`);
  assert.doesNotMatch(body, /git push|contents:\s*write|actions:\s*write|packages:\s*write/, "ingest.yml can write");
  const ingest = jobs(t).ingest;
  assert.ok(ingest, "ingest.yml has an ingest job");
  assert.ok(!ingest.some((l) => /^\s+environment:/.test(code(l))), "the ingest job enters an environment");
  assert.deepEqual(jobPermissions(ingest), { contents: "read" }, "the ingest job's permissions");
  assert.ok(!ingest.some((l) => /id-token/.test(code(l))), "the ingest job can mint an OIDC token");
});

test("ingest.yml takes no inputs: the waker sends {ref: main} only (INV-33); the work comes from the lease files", () => {
  const t = read("ingest.yml");
  const on = t.slice(t.indexOf("\non:\n"), t.indexOf("\npermissions:"));
  assert.match(on, /\n {2}workflow_dispatch:\s*\n/, "workflow_dispatch, with nothing under it");
  assert.doesNotMatch(on, /inputs:/);
  assert.match(on, /\n {2}schedule:\n/, "a schedule fallback when the waker is down");
  assert.doesNotMatch(t, /github\.event\.(inputs|client_payload)|inputs\./, "nothing reads an event payload");
  const ingest = jobs(t).ingest.join("\n");
  assert.match(ingest, /--request "\$RUNNER_TEMP\/requests\/games-request-\$LEASE\.json"/);
  assert.match(ingest, /name: games-candidate-\$\{\{ matrix\.lease \}\}/);
});

test("the signing secrets are named only in sign.yml and resign.yml, inside the publish-games job", () => {
  for (const f of files) {
    const t = read(f);
    const named = SIGNING.filter((s) => t.split("\n").some((l) => !l.trimStart().startsWith("#") && l.includes(s)));
    if (f === "sign.yml" || f === "resign.yml") {
      assert.deepEqual(named, SIGNING, `${f} should pass both`);
      for (const [name, lines] of Object.entries(jobs(t))) {
        const uses = lines.some((l) => SIGNING.some((s) => l.includes(`secrets.${s}`)));
        if (uses) assert.ok(lines.some((l) => /^ {4}environment:\s*publish-games\s*$/.test(code(l))), `${f} job ${name} uses the signing secrets outside publish-games`);
        else assert.ok(!lines.some((l) => /environment:\s*publish-games/.test(l)), `${f} job ${name} enters publish-games without needing it`);
      }
      for (const s of SIGNING) {
        for (const l of t.split("\n").filter((x) => x.includes(s) && !x.trimStart().startsWith("#"))) {
          assert.match(l.trim(), new RegExp(`^${s}: \\$\\{\\{ secrets\\.${s} \\}\\}$`), `${f}: ${s} is referenced by name only, into env`);
        }
      }
    } else {
      assert.deepEqual(named, [], `${f} names a signing secret`);
    }
  }
});

test("`data` is pushed only with the deploy key, from the publish-games job, and never with GITHUB_TOKEN", () => {
  // The ruleset "data is append-only" restricts updates of `data` to its one
  // bypass actor, the repository's write deploy key: on a repository a person
  // owns, the GitHub Actions app cannot be a bypass actor. So the token stays
  // read-only and the key reaches exactly one step, the push.
  const KEY = "GAMES_DATA_DEPLOY_KEY";
  for (const f of files) {
    const t = read(f);
    const live = t.split("\n").filter((l) => !l.trimStart().startsWith("#"));
    assert.ok(!live.some((l) => /git push/.test(l)), `${f} pushes outside bin/push-data.sh`);
    assert.ok(!live.some((l) => /^\s*contents:\s*write/.test(code(l))), `${f} gives GITHUB_TOKEN write`);
    const refs = live.filter((l) => l.includes(KEY));
    if (f !== "sign.yml" && f !== "resign.yml") {
      assert.deepEqual(refs, [], `${f} names the deploy key`);
      continue;
    }
    assert.deepEqual(refs.map((l) => l.trim()), [`${KEY}: \${{ secrets.${KEY} }}`], `${f}: the deploy key goes, by name, into one step's env`);
    const i = live.findIndex((l) => l.includes(KEY));
    const step = live.slice(live.slice(0, i).findLastIndex((l) => /^ {6}- /.test(l)), live.findIndex((l, j) => j > i && /^ {6}- /.test(l)) >>> 0);
    assert.ok(step.some((l) => /^ {10}bin\/push-data\.sh catalogue-data "/.test(l)), `${f}: the step holding the deploy key is not the push`);
    for (const [name, lines] of Object.entries(jobs(t))) {
      if (lines.some((l) => l.includes(KEY))) assert.ok(lines.some((l) => /^ {4}environment:\s*publish-games\s*$/.test(code(l))), `${f} job ${name} uses the deploy key outside publish-games`);
    }
    const checkouts = t.split(/\n {6}- /).filter((s) => /uses: actions\/checkout@/.test(s));
    for (const c of checkouts) assert.match(c, /persist-credentials: false/, `${f}: a checkout keeps GITHUB_TOKEN on disk`);
  }
  const sh = fs.readFileSync(path.join(ROOT, "bin", "push-data.sh"), "utf8");
  assert.ok((fs.statSync(path.join(ROOT, "bin", "push-data.sh")).mode & 0o111) !== 0, "bin/push-data.sh is not executable");
  assert.match(sh, /StrictHostKeyChecking=yes/);
  assert.match(sh, /UserKnownHostsFile=/);
  assert.match(sh, /github\.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl/);
  assert.match(sh, /git push -q "git@github\.com:\$\{GITHUB_REPOSITORY\}\.git" HEAD:data/);
});

test("every action is pinned to the peeled commit recorded in action-pins.json", () => {
  for (const f of files) {
    for (const l of read(f).split("\n")) {
      const m = /^\s*(?:- )?uses:\s*([^\s#]+)/.exec(l);
      if (!m) continue;
      const ref = /^([\w.-]+\/[\w.-]+)@([0-9a-f]{40})$/.exec(m[1]);
      assert.ok(ref, `${f}: ${m[1]} is not pinned by a commit SHA`);
      assert.ok(PINS[ref[1]], `${f}: ${ref[1]} is not in action-pins.json`);
      assert.equal(ref[2], PINS[ref[1]].sha, `${f}: ${ref[1]} is not pinned to ${PINS[ref[1]].tag}'s commit`);
      assert.match(l, new RegExp(`# ${PINS[ref[1]].tag.replace(/\./g, "\\.")}\\s*$`), `${f}: ${ref[1]}'s pin carries its tag as a comment`);
    }
  }
});

test("permissions are deny-by-default at the top and minimal per job", () => {
  const allowed = {
    "ingest.yml": { work: { contents: "read", "id-token": "write" }, ingest: { contents: "read" }, report: { contents: "read", "id-token": "write" } },
    "sign.yml": { work: { contents: "read", actions: "read", "id-token": "write" }, sign: { contents: "read", actions: "read" }, report: { contents: "read", "id-token": "write" } },
    "resign.yml": { resign: { contents: "read" } },
    "promote.yml": { promote: { contents: "read" } },
    "ci.yml": { tests: { contents: "read" }, vendored: { contents: "read" } },
  };
  for (const f of files) {
    const t = read(f);
    assert.ok(t.split("\n").includes("permissions: {}"), `${f} has no top-level permissions: {}`);
    const js = jobs(t);
    assert.deepEqual(Object.keys(js).sort(), Object.keys(allowed[f]).sort(), `${f} jobs`);
    for (const [name, lines] of Object.entries(js)) assert.deepEqual(jobPermissions(lines), allowed[f][name], `${f} job ${name}`);
  }
});

test("no `${{ }}` expression inside any run: script, and no pull_request_target", () => {
  for (const f of files) {
    const t = read(f);
    for (const s of runScripts(t)) assert.ok(!s.includes("${{"), `${f}: a run: script interpolates an expression:\n${s}`);
    assert.doesNotMatch(t, /pull_request_target/, `${f} uses pull_request_target`);
  }
});

test("sign.yml pulls its work: no event payload, a skip when there is nothing to sign, candidates by pattern, only from main's ingest.yml", () => {
  const t = read("sign.yml");
  const js = jobs(t);
  assert.doesNotMatch(t, /github\.event\.(inputs|client_payload)|--from-event|GITHUB_EVENT_PATH/, "nothing reads an event payload");
  const work = js.work.join("\n");
  assert.match(work, /node bin\/service\.mjs sign-work --out "\$RUNNER_TEMP\/work" --floors catalogue-data\/floors\.json$/m);
  assert.match(work, /ref: data\n {10}path: catalogue-data\n {10}sparse-checkout: \/floors\.json\n/, "the work job reads the state's floors, and nothing else of `data`");
  for (const cond of ["head_branch == 'main'", "path == '.github/workflows/ingest.yml'", "head_repository.full_name == github.repository"]) {
    assert.ok(work.includes(`github.event.workflow_run.${cond}`), `the work job checks workflow_run.${cond}`);
  }
  const sign = js.sign.join("\n");
  assert.match(sign, /^ {4}if: needs\.work\.outputs\.todo == 'true'$/m, "the signing job is skipped when there is nothing to sign");
  assert.match(sign, /pattern: games-candidate-\*/);
  assert.match(sign, /--acts "\$RUNNER_TEMP\/work\/acts\.json" --health "\$RUNNER_TEMP\/work\/health\.json"/);
  assert.match(js.report.join("\n"), /node bin\/service\.mjs sign-report --report/);
  assert.match(read("resign.yml"), /\n {2}schedule:\n/, "resign.yml keeps the scheduled re-sign");
});

test("resign.yml is due often enough that a run GitHub starts 18 hours late still beats the clients' 26 hours", () => {
  const crons = [...read("resign.yml").matchAll(/^ {4}- cron: "([^"]+)"$/gm)].map((m) => m[1]);
  assert.equal(crons.length, 1);
  const every = /^([1-9]|[1-5]\d) \*\/(\d+) \* \* \*$/.exec(crons[0]);
  assert.ok(every, `${crons[0]} is not "<minute> */<hours> * * *", off the full hour, which GitHub delays most`);
  const LATE_H = 18; // measured: the 03:17 run of 2026-12-01 ended at 20:58
  assert.ok(Number(every[2]) + LATE_H < 26 - 2, `every ${every[2]} h leaves under two hours when a run is ${LATE_H} h late`);
});

test("a merged policy file is signed at once: resign.yml runs on main when one changes, and on no other push", () => {
  const t = read("resign.yml");
  const push = /\n {2}push:\n {4}branches: \[main\]\n {4}paths: \[([^\]]+)\]\n/.exec(t);
  assert.ok(push, "resign.yml has no push trigger limited to main and to named files");
  const paths = push[1].split(", ");
  assert.deepEqual(paths, ["first-party.json", "loaders.json", "excluded.json"]);
  for (const f of paths) assert.ok(fs.existsSync(path.join(ROOT, f)), `${f} is not in the repository, so its merge would sign nothing`);
  assert.doesNotMatch(t, /pull_request/, "a pull request must never start the re-signer");
});

test("games-service: only the work and report jobs enter it, never beside a secret, and every one of them does", () => {
  const SERVICE_JOBS = { "ingest.yml": ["work", "report"], "sign.yml": ["work", "report"] };
  for (const f of files) {
    for (const [name, lines] of Object.entries(jobs(read(f)))) {
      const live = lines.map(code).filter((l) => !l.trimStart().startsWith("#"));
      const inService = live.some((l) => /games-service/.test(l));
      const expected = (SERVICE_JOBS[f] ?? []).includes(name);
      assert.equal(inService, expected, `${f} job ${name} ${expected ? "must" : "must not"} enter games-service`);
      if (!inService) continue;
      assert.ok(live.some((l) => /^ {4}environment:\s*games-service\s*$/.test(l)), `${f} job ${name}: games-service is its environment, by name`);
      assert.ok(!live.some((l) => /secrets[.:]/.test(l)), `${f} job ${name} references a secret beside games-service`);
      assert.equal(jobPermissions(lines)["id-token"], "write", `${f} job ${name} authenticates by OIDC`);
    }
  }
});

test("no workflow takes repository_dispatch: the service holds no credential to send one (OD-12, INV-33)", () => {
  for (const f of files) {
    const live = read(f).split("\n").filter((l) => !l.trimStart().startsWith("#")).join("\n");
    assert.doesNotMatch(live, /repository_dispatch/, `${f} listens for repository_dispatch`);
  }
});

test("the signer and the re-signer share one concurrency group; nothing cancels a signing run, waiting ones included", () => {
  for (const f of ["sign.yml", "resign.yml"]) {
    const t = read(f);
    assert.match(t, /\nconcurrency:\n {2}group: publish-games\n {2}cancel-in-progress: false\n(?: {2}#.*\n)* {2}queue: max\n/, `${f}: a waiting run must not be displaced by a later one`);
  }
});

test("until the games service is live, no scheduled or chained job runs: ingest, sign and resign wait for vars.GAMES_LIVE (a manual dispatch always runs)", () => {
  // Before lane C deploys, a scheduled ingest every 15 minutes found no
  // service, failed, and GitHub mailed the owner each time. A job whose `if`
  // is false is SKIPPED, which is not a failure.
  for (const [file, job] of [["ingest.yml", "work"], ["sign.yml", "work"], ["resign.yml", "resign"]]) {
    const t = read(file);
    const start = t.indexOf(`\n  ${job}:\n`);
    assert.ok(start >= 0, `${file} has no job ${job}`);
    const head = t.slice(start, t.indexOf("runs-on:", start));
    assert.match(head, /github\.event_name == 'workflow_dispatch'/, `${file} ${job}: a manual dispatch must still run`);
    assert.match(head, /vars\.GAMES_LIVE == 'true'/, `${file} ${job}: not gated on GAMES_LIVE`);
  }
});

test("promote.yml without the first-party App ends green with a warning; with it, the token is minted and the plan applied", () => {
  const steps = read("promote.yml").split(/\n(?=      - )/);
  const step = (name) => steps.find((x) => x.startsWith(`      - name: ${name}`)) ?? assert.fail(`no step ${name}`);
  const unconfigured = step("Promote not configured");
  assert.match(unconfigured, /\n        if: vars\.PROMOTE_APP_ID == ''\n/);
  assert.match(unconfigured, /bin\/promote\.mjs .*--unconfigured\b/);
  assert.doesNotMatch(unconfigured, /secrets\.|--apply/, "the unconfigured step holds no secret and applies nothing");
  for (const name of ["Mint the first-party App token", "Promote and demote"]) {
    assert.match(step(name), /\n        if: vars\.PROMOTE_APP_ID != ''\n/, `${name} runs only once the App is configured`);
  }
  assert.match(step("Promote and demote"), /--apply\b/);
});
