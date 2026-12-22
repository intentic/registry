// node --test .github/scripts/*.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { bumpProblems, hasCurrentReview, isFirstParty, run, serialize, withPin } from "./bump-first-party.mjs";

const OLD = "1".repeat(40);
const NEW = "2".repeat(40);

const review = (sha, repo = "intentic/extension-demo") => ({
    sha,
    url: `https://github.com/${repo}.git`,
    policy: "intentic-internal-deterministic-v1",
    reviewer: "intentic-deterministic-only",
    reviewedAt: "2026-12-16T19:30:00.000Z",
    runId: "1",
    deterministic: { policy: "intentic-extension-deterministic-v1", scanner: "trivy", version: "0.72.0", runId: "1" },
});

const entry = (sha, extra = {}) => ({
    name: "intentic.demo",
    description: "A demo",
    version: "1.0.0",
    kind: "extension",
    trust: "listed",
    securityReview: review(sha),
    source: { source: "github", repo: "intentic/extension-demo", sha },
    ...extra,
});

const other = { name: "acme.other", kind: "extension", trust: "listed", source: { source: "github", repo: "acme/other", sha: OLD } };
const registry = (...plugins) => ({ name: "intentic", plugins });

// What the workflow opens, and what admission then adds to it.
const opened = (base) => withPin(base, "intentic.demo", NEW);
const admitted = (base) => ({
    ...opened(base),
    plugins: opened(base).plugins.map((e) => (e.name === "intentic.demo" ? { ...e, securityReview: review(NEW) } : e)),
});

test("withPin moves the sha, drops the stale review and keeps the rest in place", () => {
    const base = registry(entry(OLD), other);
    const next = opened(base);
    assert.equal(next.plugins[0].source.sha, NEW);
    assert.equal(next.plugins[0].securityReview, undefined);
    assert.deepEqual(Object.keys(next.plugins[0]), ["name", "description", "version", "kind", "trust", "source"]);
    assert.deepEqual(next.plugins[1], other);
    assert.equal(base.plugins[0].source.sha, OLD, "the input is not mutated");
});

test("serialize writes the file's own format: four spaces and a final newline", () => {
    assert.equal(serialize({ a: [1] }), '{\n    "a": [\n        1\n    ]\n}\n');
});

test("first party means a sha-pinned extension under the intentic org", () => {
    assert.equal(isFirstParty(entry(OLD)), true);
    assert.equal(isFirstParty(other), false);
    assert.equal(isFirstParty(entry(OLD, { source: { source: "github", repo: "intentic-evil/extension-demo", sha: OLD } })), false);
    assert.equal(isFirstParty(entry(OLD, { source: { source: "github", repo: "intentic/a/b", sha: OLD } })), false);
    assert.equal(isFirstParty(entry(OLD, { trust: "blocked" })), false);
    assert.equal(isFirstParty(entry(OLD, { kind: "plugin" })), false);
    assert.equal(isFirstParty(entry("main")), false);
});

test("a review counts only for the pinned sha, under the internal policy and pinned scanner", () => {
    assert.equal(hasCurrentReview(entry(OLD)), true);
    assert.equal(hasCurrentReview(entry(NEW, { securityReview: review(OLD) })), false);
    assert.equal(hasCurrentReview(entry(OLD, { securityReview: { ...review(OLD), reviewer: "someone" } })), false);
    assert.equal(
        hasCurrentReview(entry(OLD, { securityReview: { ...review(OLD), deterministic: { ...review(OLD).deterministic, version: "0.73.0" } } })),
        false,
    );
    assert.equal(hasCurrentReview(entry(OLD, { securityReview: undefined })), false);
    const agentGate = { ...review(OLD), policy: "intentic-extension-security-v1", reviewer: "intentic-agent-gate" };
    assert.equal(hasCurrentReview(entry(OLD, { securityReview: agentGate })), true);
    assert.equal(hasCurrentReview(entry(OLD, { securityReview: { ...agentGate, reviewer: "intentic-deterministic-only" } })), false);
});

test("an admitted bump is mergeable", () => {
    const base = registry(entry(OLD), other);
    assert.deepEqual(bumpProblems(base, admitted(base), "intentic.demo"), []);
});

test("key order does not count: the admission bot rewrites entries in its own order", () => {
    const base = registry(entry(OLD), other);
    const head = admitted(base);
    const { name, kind, trust, source } = other;
    head.plugins[1] = { source, trust, kind, name };
    assert.deepEqual(bumpProblems(base, head, "intentic.demo"), []);
});

test("a bump admission has not reviewed yet waits", () => {
    const base = registry(entry(OLD), other);
    assert.match(bumpProblems(base, opened(base), "intentic.demo").join(), /has not recorded the review/u);
});

test("anything beyond the one pin is refused", () => {
    const base = registry(entry(OLD), other);

    const touchesOther = admitted(base);
    touchesOther.plugins[1] = { ...other, source: { ...other.source, sha: NEW } };
    assert.match(bumpProblems(base, touchesOther, "intentic.demo").join(), /not intentic\.demo alone/u);

    const renamesRepo = admitted(base);
    renamesRepo.plugins[0] = {
        ...renamesRepo.plugins[0],
        source: { ...renamesRepo.plugins[0].source, repo: "intentic/extension-elsewhere" },
        securityReview: review(NEW, "intentic/extension-elsewhere"),
    };
    assert.match(bumpProblems(base, renamesRepo, "intentic.demo").join(), /more of intentic\.demo than its pin/u);

    const editsMetadata = admitted(base);
    editsMetadata.plugins[0] = { ...editsMetadata.plugins[0], trust: "verified" };
    assert.match(bumpProblems(base, editsMetadata, "intentic.demo").join(), /more of intentic\.demo than its pin/u);

    const addsEntry = admitted(base);
    addsEntry.plugins.push({ ...other, name: "acme.new" });
    assert.match(bumpProblems(base, addsEntry, "intentic.demo").join(), /acme\.new/u);

    const editsHeader = { ...admitted(base), name: "elsewhere" };
    assert.match(bumpProblems(base, editsHeader, "intentic.demo").join(), /outside the plugin list/u);

    assert.match(bumpProblems(base, admitted(base), "acme.other").join(), /not acme\.other alone/u);
    assert.match(bumpProblems(base, base, "intentic.demo").join(), /changes nothing/u);
});

test("an outside source is never merged by the workflow, reviewed or not", () => {
    const outside = (sha) => ({ ...other, name: "acme.thing", securityReview: review(sha, "acme/other") });
    const base = registry(outside(OLD));
    const head = registry({ ...outside(NEW), source: { ...other.source, sha: NEW } });
    assert.match(bumpProblems(base, head, "acme.thing").join(), /not a first-party source/u);
});

test("a duplicated name is refused", () => {
    const base = registry(entry(OLD), other);
    const head = admitted(base);
    head.plugins.push(head.plugins[0]);
    assert.match(bumpProblems(base, head, "intentic.demo").join(), /twice/u);
});

test("an open bump is renamed before its branch moves, so the last admission run scans the new head", async (t) => {
    const HEAD = "3".repeat(40);
    const pull = { number: 7, title: "old", head: { ref: "bump/intentic.demo", sha: "4".repeat(40), repo: { full_name: "intentic/registry" } } };
    const base = registry(entry(OLD));
    const answers = [
        [/^repos\/intentic\/registry$/u, { default_branch: "main" }],
        [/^repos\/intentic\/extension-demo$/u, { default_branch: "main" }],
        [/\/pulls\?state=open/u, [pull]],
        [/\/contents\/.*ref=4+$/u, opened(base)],
        [/\/contents\//u, base],
        [/registry\/compare\//u, { behind_by: 0 }],
        [/extension-demo\/compare\//u, { ahead_by: 1 }],
        [/registry\/commits\/main$/u, "5".repeat(40)],
        [/extension-demo\/commits\/main$/u, HEAD],
        [/\/check-runs/u, { check_runs: [] }],
        [/\/git\/commits\//u, { tree: { sha: "6".repeat(40) } }],
        [/\/git\/ref\/heads\//u, {}],
    ];
    const writes = [];
    t.mock.method(console, "log", () => {});
    t.mock.method(globalThis, "fetch", async (url, { method }) => {
        const path = url.replace("https://api.test/", "");
        if (method !== "GET") {
            writes.push(`${method} ${path}`);
            return Response.json({ sha: "7".repeat(40) });
        }
        const answer = answers.find(([pattern]) => pattern.test(path));
        assert.ok(answer, `unexpected read of ${path}`);
        return typeof answer[1] === "string" ? new Response(answer[1]) : Response.json(answer[1]);
    });
    await run({ GITHUB_REPOSITORY: "intentic/registry", GITHUB_API_URL: "https://api.test", READ_TOKEN: "r", WRITE_TOKEN: "w" });
    assert.deepEqual(
        writes.filter((write) => write.startsWith("PATCH")),
        ["PATCH repos/intentic/registry/pulls/7", "PATCH repos/intentic/registry/git/refs/heads/bump/intentic.demo"],
    );
});
