// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Minice — https://minice.ai
//
// githubApi().tagCommit: a release tag resolves to the COMMIT every later
// check reads (the owner file, the licence, the attestation's sha, default
// branch reachability). A lightweight tag's ref names the commit; an
// annotated tag's ref names a tag OBJECT, which must be peeled, or a
// release cut from `git tag -a` would be compared by its tag object's sha
// and refused as built from some other commit.

import assert from "node:assert/strict";
import test from "node:test";

import { githubApi } from "../lib/github.mjs";

const REPO = 1472004467;
const COMMIT = "0f9bc36c976d67917af8ba1c44ffbd3a7ef7339a";
const TAG_OBJ = "c2a69ea427d53b2c0309ee211bd569167a2ba631";
const TAG_OBJ2 = "1111111111111111111111111111111111111111";

/** A fetch that answers from a map of URL path -> JSON body (absent -> 404) and records each path it was asked. */
function fakeFetch(routes) {
  const asked = [];
  const fetchImpl = async (url) => {
    const p = new URL(url).pathname;
    asked.push(p);
    if (!(p in routes)) return { ok: false, status: 404, json: async () => ({}) };
    return { ok: true, status: 200, json: async () => routes[p] };
  };
  return { fetchImpl, asked };
}

const ref = (tag) => `/repositories/${REPO}/git/ref/tags/${tag}`;
const tagObj = (sha) => `/repositories/${REPO}/git/tags/${sha}`;

test("a lightweight tag's ref names the commit directly", async () => {
  const { fetchImpl, asked } = fakeFetch({ [ref("v0.2.10")]: { object: { type: "commit", sha: COMMIT } } });
  assert.deepEqual(await githubApi({ fetchImpl }).tagCommit(REPO, "v0.2.10"), { status: "found", commit: COMMIT });
  assert.deepEqual(asked, [ref("v0.2.10")]);
});

test("an annotated tag is peeled through its tag object to the commit, never answered as the tag object", async () => {
  const { fetchImpl, asked } = fakeFetch({
    [ref("v0.2.11")]: { object: { type: "tag", sha: TAG_OBJ } },
    [tagObj(TAG_OBJ)]: { object: { type: "commit", sha: COMMIT } },
  });
  const r = await githubApi({ fetchImpl }).tagCommit(REPO, "v0.2.11");
  assert.deepEqual(r, { status: "found", commit: COMMIT });
  assert.notEqual(r.commit, TAG_OBJ);
  assert.deepEqual(asked, [ref("v0.2.11"), tagObj(TAG_OBJ)]);
});

test("a tag of a tag is peeled through both objects", async () => {
  const { fetchImpl } = fakeFetch({
    [ref("v1")]: { object: { type: "tag", sha: TAG_OBJ2 } },
    [tagObj(TAG_OBJ2)]: { object: { type: "tag", sha: TAG_OBJ } },
    [tagObj(TAG_OBJ)]: { object: { type: "commit", sha: COMMIT } },
  });
  assert.deepEqual(await githubApi({ fetchImpl }).tagCommit(REPO, "v1"), { status: "found", commit: COMMIT });
});

test("a tag that does not end at a commit, or whose tag object vanished, is a wait, never a commit", async () => {
  const tree = fakeFetch({ [ref("v1")]: { object: { type: "tag", sha: TAG_OBJ } }, [tagObj(TAG_OBJ)]: { object: { type: "tree", sha: COMMIT } } });
  assert.equal((await githubApi({ fetchImpl: tree.fetchImpl }).tagCommit(REPO, "v1")).status, "transient");
  const gone = fakeFetch({ [ref("v1")]: { object: { type: "tag", sha: TAG_OBJ } } });
  assert.equal((await githubApi({ fetchImpl: gone.fetchImpl }).tagCommit(REPO, "v1")).status, "transient");
});

test("a tag that does not exist is not_found", async () => {
  const { fetchImpl } = fakeFetch({});
  assert.equal((await githubApi({ fetchImpl }).tagCommit(REPO, "v9")).status, "not_found");
});
