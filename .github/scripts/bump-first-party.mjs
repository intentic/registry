// First-party bumps: moves every extension whose source is a repository of the intentic GitHub org to the head of that
// repository's default branch, through the same admission every listing change passes, and merges it once admission
// has passed and recorded the review for the new sha. Run by .github/workflows/bump.yml.
//
// Two passes, in this order, each idempotent:
//   1. settle: every open `bump/<extension>` pull request is brought up to date with the default branch, or merged
//      when its one change is a first-party pin whose review is current and whose `admission` check passed.
//   2. bump: every first-party entry whose upstream head moved gets its pull request opened, or moved to the new head.
//
// The registry App is a bypass actor on the default branch's ruleset, so a merge made with its token skips the required
// `admission` check. This script is therefore the gate for what it merges, and refuses anything but the one change.
//
// The review rule mirrors `isCurrentSecurityReview` in @intentic/registry (intentic repo, _shared/registry): change
// both together. The scanner version also has to match the Trivy version extension-admission.yml pins.

import { pathToFileURL } from "node:url";
import { appendFileSync } from "node:fs";

export const BRANCH_PREFIX = "bump/";
export const FILE = ".claude-plugin/marketplace.json";
// GitHub Actions, the app every `admission` check run comes from (the ruleset requires the check from it).
const ACTIONS_APP_ID = 15368;
const FULL_SHA = /^[0-9a-f]{40}$/u;
// Exactly `intentic/<repo>`: a lookalike owner is never first-party.
const INTERNAL_REPO = /^intentic\/[A-Za-z0-9._-]+$/u;
// Who may have reviewed a first-party sha: admission's deterministic-only record, or the agent gate's from before it.
const REVIEWERS = [
    { policy: "intentic-internal-deterministic-v1", reviewer: "intentic-deterministic-only" },
    { policy: "intentic-extension-security-v1", reviewer: "intentic-agent-gate" },
];
const SCAN = { policy: "intentic-extension-deterministic-v1", scanner: "trivy", version: "0.72.0" };
// An upstream head whose own checks ended like this is not taken.
const FAILED = new Set(["failure", "timed_out", "cancelled", "action_required", "startup_failure"]);

// ---- The registry file, pure --------------------------------------------------------------------------------------

export const serialize = (file) => `${JSON.stringify(file, null, 4)}\n`;

// Key order does not count: the admission bot rewrites entries in its own order.
const canonical = (value) =>
    Array.isArray(value)
        ? `[${value.map(canonical).join(",")}]`
        : value !== null && typeof value === "object"
          ? `{${Object.keys(value)
                .toSorted()
                .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`)
                .join(",")}}`
          : JSON.stringify(value);

const sourceUrl = (repo) => `https://github.com/${repo}.git`;

// A first-party extension pinned to a full sha, which is what a bump can move.
export const isFirstParty = (entry) =>
    (entry.kind ?? "plugin") === "extension" &&
    (entry.trust ?? "listed") !== "blocked" &&
    entry.source?.source === "github" &&
    typeof entry.source.repo === "string" &&
    INTERNAL_REPO.test(entry.source.repo) &&
    typeof entry.source.sha === "string" &&
    FULL_SHA.test(entry.source.sha);

export const hasCurrentReview = (entry) => {
    const review = entry.securityReview;
    return (
        review !== undefined &&
        review.sha === entry.source.sha &&
        review.url === sourceUrl(entry.source.repo) &&
        review.path === entry.source.path &&
        REVIEWERS.some(({ policy, reviewer }) => review.policy === policy && review.reviewer === reviewer) &&
        review.deterministic?.policy === SCAN.policy &&
        review.deterministic?.scanner === SCAN.scanner &&
        review.deterministic?.version === SCAN.version
    );
};

// The entry moved to `sha`, its old review dropped: it names the old sha, and admission writes the new one.
export const withPin = (file, name, sha) => ({
    ...file,
    plugins: file.plugins.map((entry) => {
        if (entry.name !== name) {
            return entry;
        }
        const { securityReview: _stale, ...rest } = entry;
        return { ...rest, source: { ...entry.source, sha } };
    }),
});

const pinless = (entry) => {
    const { securityReview: _review, ...rest } = entry;
    const { sha: _sha, ...source } = entry.source ?? {};
    return { ...rest, source };
};

// Why `head` is not a mergeable bump of `name` over `base`; empty when it is.
export const bumpProblems = (base, head, name) => {
    const problems = [];
    const index = (file, side) => {
        const byName = new Map();
        for (const entry of file.plugins ?? []) {
            if (byName.has(entry.name)) {
                problems.push(`${side} lists ${entry.name} twice`);
            }
            byName.set(entry.name, entry);
        }
        return byName;
    };
    const before = index(base, "the default branch");
    const after = index(head, "the pull request");
    const { plugins: _a, ...baseRest } = base;
    const { plugins: _b, ...headRest } = head;
    if (canonical(baseRest) !== canonical(headRest)) {
        problems.push("it changes the file outside the plugin list");
    }
    const changed = [...new Set([...before.keys(), ...after.keys()])].filter(
        (key) => canonical(before.get(key)) !== canonical(after.get(key)),
    );
    if (changed.length !== 1 || changed[0] !== name) {
        problems.push(`it changes ${changed.length === 0 ? "nothing" : changed.join(", ")}, not ${name} alone`);
        return problems;
    }
    const was = before.get(name);
    const now = after.get(name);
    if (was === undefined || now === undefined) {
        problems.push(`it adds or removes ${name}`);
        return problems;
    }
    if (canonical(pinless(was)) !== canonical(pinless(now))) {
        problems.push(`it changes more of ${name} than its pin and review`);
    }
    if (!isFirstParty(now) || !isFirstParty(was) || was.source.repo !== now.source.repo) {
        problems.push(`${name} is not a first-party source pinned to a full sha on both sides`);
        return problems;
    }
    if (was.source.sha === now.source.sha) {
        problems.push(`it does not move ${name}`);
    }
    if (!hasCurrentReview(now)) {
        problems.push(`admission has not recorded the review for ${now.source.sha.slice(0, 7)} yet`);
    }
    return problems;
};

// ---- GitHub -------------------------------------------------------------------------------------------------------

// What a write pinned to a head sha answers when the branch moved since it was read (admission pushing its review, a
// person pushing): the pull request is not broken, it is read again on the next pass.
export const MOVED = Symbol("moved");
const headMoved = (status, text) => (status === 409 || status === 422) && /head (sha|ref|branch)/iu.test(text);

const client = (apiUrl, token) => {
    const call = async (method, path, { body, accept, missing, moved } = {}) => {
        const response = await fetch(`${apiUrl}/${path}`, {
            method,
            headers: {
                authorization: `Bearer ${token}`,
                accept: accept ?? "application/vnd.github+json",
                "x-github-api-version": "2022-11-28",
                ...(body === undefined ? {} : { "content-type": "application/json" }),
            },
            ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        });
        if (missing && response.status === 404) {
            return undefined;
        }
        if (!response.ok) {
            const text = await response.text();
            if (moved && headMoved(response.status, text)) {
                return MOVED;
            }
            throw new Error(`${method} ${path} answered ${response.status}: ${text.slice(0, 500)}`);
        }
        if (response.status === 204) {
            return undefined;
        }
        return accept === undefined ? response.json() : response.text();
    };
    return {
        get: (path, options) => call("GET", path, options),
        send: (method, path, body, options) => call(method, path, { ...options, body }),
    };
};

const RAW = "application/vnd.github.raw+json";
const SHA = "application/vnd.github.sha";

export const run = async (env = process.env) => {
    const repository = env.GITHUB_REPOSITORY;
    const apiUrl = (env.GITHUB_API_URL ?? "https://api.github.com").replace(/\/$/u, "");
    const dry = env.DRY_RUN === "1" || env.DRY_RUN === "true";
    if (!repository || !env.READ_TOKEN || (!dry && !env.WRITE_TOKEN)) {
        throw new Error("needs GITHUB_REPOSITORY, READ_TOKEN and, unless DRY_RUN, WRITE_TOKEN");
    }
    const read = client(apiUrl, env.READ_TOKEN);
    const write = dry ? undefined : client(apiUrl, env.WRITE_TOKEN);
    const lines = [];
    const say = (line) => {
        lines.push(line);
        console.log(line);
    };
    const owner = repository.split("/")[0];
    // One pull request or entry failing (a conflict, a vanished branch) is reported and leaves the others to go on.
    let failures = 0;
    const guarded = async (what, work) => {
        try {
            await work();
        } catch (error) {
            failures += 1;
            say(`- ${what}: failed, ${error instanceof Error ? error.message : String(error)}`);
        }
    };

    const { default_branch: defaultBranch } = await read.get(`repos/${repository}`);
    const fileAt = async (ref) => JSON.parse(await read.get(`repos/${repository}/contents/${FILE}?ref=${ref}`, { accept: RAW }));
    // Oldest first, the order they are merged in.
    const openBumps = async () =>
        (await read.get(`repos/${repository}/pulls?state=open&per_page=100`))
            .filter((pull) => pull.head.ref.startsWith(BRANCH_PREFIX) && pull.head.repo?.full_name === repository)
            .toSorted((a, b) => a.number - b.number);
    // Whether `sha` is on the upstream default branch: a bump never pins a commit from a side branch.
    const onDefaultBranch = async (repo, branch, sha) => {
        const compared = await read.get(`repos/${repo}/compare/${sha}...${branch}`, { missing: true });
        return compared !== undefined && (compared.status === "identical" || compared.status === "ahead");
    };

    say(`## First-party bumps${dry ? " (dry run)" : ""}`);

    // 1. settle the open pull requests. A merge leaves every other bump behind, and bringing one up to date runs its
    // admission again, so only one is brought up to date per pass: the queue drains one admission at a time instead of
    // every open bump being re-admitted after every merge.
    let updated = false;
    const settle = async (pull) => {
        const name = pull.head.ref.slice(BRANCH_PREFIX.length);
        const at = `#${pull.number} (${name})`;
        const behind = await read.get(`repos/${repository}/compare/${defaultBranch}...${pull.head.sha}`);
        if (behind.behind_by > 0) {
            if (updated) {
                say(`- ${at}: behind ${defaultBranch}, waits for the one ahead of it`);
                return;
            }
            updated = true;
            const result = await write?.send(
                "PUT",
                `repos/${repository}/pulls/${pull.number}/update-branch`,
                { expected_head_sha: pull.head.sha },
                { moved: true },
            );
            say(
                result === MOVED
                    ? `- ${at}: behind ${defaultBranch}, but its branch moved while being brought up to date; next pass`
                    : `- ${at}: behind ${defaultBranch}; ${dry ? "would be brought" : "brought"} up to date, admission runs again`,
            );
            return;
        }
        const proposed = await fileAt(pull.head.sha);
        const problems = bumpProblems(await fileAt(defaultBranch), proposed, name);
        if (problems.length > 0) {
            say(`- ${at}: not merged, ${problems.join("; ")}`);
            return;
        }
        const entry = proposed.plugins.find((candidate) => candidate.name === name);
        const upstream = await read.get(`repos/${entry.source.repo}`);
        if (!(await onDefaultBranch(entry.source.repo, upstream.default_branch, entry.source.sha))) {
            say(`- ${at}: not merged, ${entry.source.sha.slice(0, 7)} is not on ${entry.source.repo}'s ${upstream.default_branch}`);
            return;
        }
        const checks = await read.get(
            `repos/${repository}/commits/${pull.head.sha}/check-runs?check_name=admission&app_id=${ACTIONS_APP_ID}&filter=latest`,
        );
        const admission = checks.check_runs[0];
        if (admission?.conclusion !== "success") {
            say(`- ${at}: waiting for admission (${admission === undefined ? "not started" : (admission.conclusion ?? admission.status)})`);
            return;
        }
        const merged = await write?.send(
            "PUT",
            `repos/${repository}/pulls/${pull.number}/merge`,
            {
                merge_method: "squash",
                sha: pull.head.sha,
                commit_title: `${pull.title} (#${pull.number})`,
                commit_message: "",
            },
            { moved: true },
        );
        if (merged === MOVED) {
            say(`- ${at}: admitted at ${entry.source.sha.slice(0, 7)}, but its branch moved before the merge; next pass`);
            return;
        }
        say(`- ${at}: admitted at ${entry.source.sha.slice(0, 7)}, ${dry ? "would be merged" : "merged"}`);
        await write?.send("DELETE", `repos/${repository}/git/refs/heads/${pull.head.ref}`);
    };
    for (const pull of await openBumps()) {
        await guarded(`#${pull.number}`, () => settle(pull));
    }

    // 2. open or move a pull request for every first-party entry whose upstream moved.
    const mainSha = (await read.get(`repos/${repository}/commits/${defaultBranch}`, { accept: SHA })).trim();
    const mainTree = (await read.get(`repos/${repository}/git/commits/${mainSha}`)).tree.sha;
    const file = await fileAt(mainSha);
    const open = await openBumps();
    const bump = async (entry) => {
        const { name } = entry;
        const { repo, sha: pinned } = entry.source;
        const upstream = await read.get(`repos/${repo}`, { missing: true });
        if (upstream === undefined || upstream.archived) {
            say(`- ${name}: ${repo} is ${upstream === undefined ? "gone" : "archived"}, left alone`);
            return;
        }
        const head = (await read.get(`repos/${repo}/commits/${upstream.default_branch}`, { accept: SHA })).trim();
        if (head === pinned) {
            if (!hasCurrentReview(entry)) {
                say(`- ${name}: pinned at its head ${pinned.slice(0, 7)} without a current review; its next commit re-admits it`);
            }
            return;
        }
        const upstreamChecks = (await read.get(`repos/${repo}/commits/${head}/check-runs?filter=latest&per_page=100`)).check_runs;
        if (upstreamChecks.some((check) => check.status !== "completed")) {
            say(`- ${name}: ${head.slice(0, 7)} still has checks running in ${repo}; next pass`);
            return;
        }
        if (upstreamChecks.some((check) => FAILED.has(check.conclusion))) {
            say(`- ${name}: ${head.slice(0, 7)} failed its own checks in ${repo}; not bumped`);
            return;
        }
        const branch = `${BRANCH_PREFIX}${name}`;
        const title = `chore: bump ${name} to ${head.slice(0, 7)}`;
        const existing = open.find((pull) => pull.head.ref === branch);
        if (existing !== undefined) {
            const proposed = (await fileAt(existing.head.sha)).plugins.find((candidate) => candidate.name === name);
            if (proposed?.source?.sha === head) {
                say(`- ${name}: #${existing.number} already proposes ${head.slice(0, 7)}`);
                return;
            }
        } else {
            const closed = await read.get(`repos/${repository}/pulls?state=closed&head=${owner}:${branch}&per_page=30`);
            if (closed.some((pull) => pull.merged_at === null && pull.title === title)) {
                say(`- ${name}: a maintainer closed the bump to ${head.slice(0, 7)}; waiting for its next commit`);
                return;
            }
        }
        const compared = await read.get(`repos/${repo}/compare/${pinned}...${head}`, { missing: true });
        const ahead = compared?.ahead_by;
        say(
            `- ${name}: ${pinned.slice(0, 7)} → ${head.slice(0, 7)}${ahead === undefined ? "" : ` (${ahead} commit${ahead === 1 ? "" : "s"})`}, ` +
                (existing === undefined
                    ? dry
                        ? "would open a pull request"
                        : "pull request opened"
                    : `#${existing.number} ${dry ? "would move" : "moved"} to it`),
        );
        if (write === undefined) {
            return;
        }
        const tree = await write.send("POST", `repos/${repository}/git/trees`, {
            base_tree: mainTree,
            tree: [{ path: FILE, mode: "100644", type: "blob", content: serialize(withPin(file, name, head)) }],
        });
        const commit = await write.send("POST", `repos/${repository}/git/commits`, { message: title, tree: tree.sha, parents: [mainSha] });
        // Renamed before its branch moves, never after: the rename starts an admission run too, on the head it saw, and
        // admission keeps only the newest run. Renamed last, it cancels the new head's scan and repeats the old one's.
        if (existing !== undefined) {
            await write.send("PATCH", `repos/${repository}/pulls/${existing.number}`, { title });
        }
        const ref = await read.get(`repos/${repository}/git/ref/heads/${branch}`, { missing: true });
        if (ref === undefined) {
            await write.send("POST", `repos/${repository}/git/refs`, { ref: `refs/heads/${branch}`, sha: commit.sha });
        } else {
            await write.send("PATCH", `repos/${repository}/git/refs/heads/${branch}`, { sha: commit.sha, force: true });
        }
        if (existing === undefined) {
            await write.send("POST", `repos/${repository}/pulls`, {
                title,
                head: branch,
                base: defaultBranch,
                body: [
                    `Moves \`${name}\` from \`${pinned.slice(0, 7)}\` to \`${head.slice(0, 7)}\`, the head of \`${repo}\`'s \`${upstream.default_branch}\`: https://github.com/${repo}/compare/${pinned}...${head}`,
                    "",
                    "Opened by `bump.yml`. Admission scans the new sha and records its review on this branch; the same workflow then merges it. Close it to keep this sha out: the next upstream commit opens a new one.",
                ].join("\n"),
            });
        }
    };
    for (const entry of file.plugins.filter(isFirstParty)) {
        await guarded(entry.name, () => bump(entry));
    }

    if (lines.length === 1) {
        say("Every first-party extension is pinned at its head.");
    }
    if (env.GITHUB_STEP_SUMMARY) {
        appendFileSync(env.GITHUB_STEP_SUMMARY, `${lines.join("\n")}\n`);
    }
    if (failures > 0) {
        process.exitCode = 1;
    }
};

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
    await run();
}
