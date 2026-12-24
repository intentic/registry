# registry

The official intentic extension registry: a git repository of commit-pinned pointers that sandboxes browse and install from and that intentic.dev renders as its extension gallery.

```mermaid
flowchart LR
    topic["Repos tagged<br/>intentic-extension"] --> scan["scan.yml<br/>nightly"]
    scan -->|"one PR per new extension"| market(["marketplace.json"])
    scan -->|"stars, last push"| facts["registry.generated.json"]
    admission["extension-admission.yml<br/>audit, Trivy, gate"] --> market
    upstream["intentic/extension-*<br/>default branch moved"] --> bump["bump.yml<br/>every 15 min"]
    bump -->|"one PR per moved extension,<br/>merged once admitted"| admission
    market --> sandbox["Sandbox<br/>Extensions tab, installs"]
    market --> site["intentic.dev/extensions"]
    facts --> site
```

- `.claude-plugin/marketplace.json` is Claude Code's plugin-marketplace format plus intentic's `kind` and `trust` fields. Each entry pins a source repository and a full commit sha, the exact bytes an install clones. It changes only through reviewed pull requests.
- `.claude-plugin/registry.generated.json` holds facts read off GitHub (stars, last push, `scannedAt`). The scan commits it straight to the default branch, so a refresh never conflicts with a review.
- First-party extensions follow their repository without anyone opening a pull request. `bump.yml` is scheduled every 15 minutes (GitHub skips many of those runs) and runs after every admission run. For each entry whose source is `github.com/intentic/<repo>` and whose default branch has moved, it opens one `bump/<extension>` pull request (the sha moved, the old review dropped). Admission scans the new sha and records its review on that branch, and the workflow then merges it. It merges only a pull request whose single change is that entry's pin and review, whose review names the new sha, whose `admission` check passed, and whose sha is on the upstream default branch. The registry App bypasses the ruleset, so these checks in the script are the gate for its merges. A head whose own checks are running or failed waits; closing a bump keeps that sha out until the next upstream commit. After a merge the other open bumps fall behind the default branch, and the workflow brings them up to date one at a time. Outside sources are never bumped.
- Discovery never lists anything: `scan.yml` runs a pinned `@intentic/registry-scan` and opens a pull request per newly tagged repository.
- `extension-admission.yml` gates every change to `marketplace.json`. It reads the candidate file through the API without checking out the pull request, audits the diff, scans the pinned source with Trivy in a job without secrets (all but its rule against root containers, which a layer of the sandbox's image cannot meet), and asks the intentic security gate about each changed sha. Sources owned by the intentic GitHub org (`github.com/intentic/<repo>`) skip the gate: Trivy alone admits them, and their record names the `intentic-deterministic-only` reviewer. Extension code is never run. The gate is switched off for now (`INTENTIC_GATE: "off"` on the `admission` job) while no gate sandbox runs: outside sources are admitted on the audit and Trivy scan without a `securityReview` record. A pass amends the branch with the `securityReview` evidence; authors never write it themselves.
- Trust is `listed` (passed Trivy and the agent audit, or Trivy alone for an intentic-org source), `verified` (also read by a human) or `blocked`. A blocked entry stays in the file with its reason so installed sandboxes can be warned.
- The schema and the two file paths live in `@intentic/registry` in the intentic repository.

## Enabling the workflows

1. Set `REGISTRY_SCAN_VERSION` to one exact published `@intentic/registry-scan` version.
2. Install a registry GitHub App with Contents and Pull requests read/write. Put its id in `REGISTRY_APP_ID` and its private key in `REGISTRY_APP_PRIVATE_KEY`.
3. Create the gate sandbox with `sandboxes create registry-gate --definition .intentic/registry-gate.sandbox.toml`, connect its model, and store the URL of its `extension-security-gate` workflow as `INTENTIC_EXTENSION_GATE_URL`.
4. Make `extension admission / admission` a required check on the default branch and require branches to be up to date. Only the registry App may bypass it, for the nightly facts refresh.
5. On a public repository, add an organization Actions policy (Settings → Actions → Policies) targeting this repository whose allowed events include `pull_request_target`. GitHub blocks that event on public repositories by default, and without the policy every admission run ends in `startup_failure` with no jobs and no error message.

## Key files

- [.claude-plugin/marketplace.json](.claude-plugin/marketplace.json) — the curated listing.
- [.claude-plugin/registry.generated.json](.claude-plugin/registry.generated.json) — bot-written facts per entry.
- [.github/workflows/scan.yml](.github/workflows/scan.yml) — nightly discovery and fact refresh.
- [.github/workflows/extension-admission.yml](.github/workflows/extension-admission.yml) — the admission gate for listing changes.
- [.github/workflows/bump.yml](.github/workflows/bump.yml) and [.github/scripts/bump-first-party.mjs](.github/scripts/bump-first-party.mjs) — first-party bumps, opened and merged without a person; `node --test .github/scripts/*.test.mjs` tests the merge gate. Run it by hand with `dry-run` to see what it would do.
- [.intentic/registry-gate.sandbox.toml](.intentic/registry-gate.sandbox.toml) — definition of the sandbox that runs the security gate.
- [.intentic/config/workflows.json](.intentic/config/workflows.json) — the audit the gate runs; changes merge here first, then get pulled into that sandbox.
