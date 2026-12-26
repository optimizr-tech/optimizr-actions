# Optimizr Actions

Reusable GitHub Actions workflows and composite actions for Optimizr projects.

Use the [service supervision prompt](docs/SERVICE_SUPERVISION_PROMPT.md) when starting a service session.

## Public boundary

This repository contains only generic automation. It must never contain credentials, private keys, host addresses, customer data, production configuration, or private-repository dependencies. Consumer repositories own their secrets, service lifecycle, and product-specific checks.

Optimizr-managed consumers should use the floating `v1` tag so compatible automation fixes propagate without repository-by-repository pin updates. The tag moves only after this repository's release validation succeeds, and every change published within `v1` must preserve existing caller contracts. Use an immutable commit SHA only where a consumer's threat model requires independent review and explicit upgrades. Changes to reusable workflows, composite actions, or canonical consumer templates trigger validation and publication of `v1`.

The self-hosted VPS deploy reusable captures status and logs from failed one-shot Compose services, including containers that have already stopped, so consumer runs retain the root-cause output instead of only Compose's exit code.

Both VPS deploy reusables retry the required security-evidence artifact upload
at most three times, with short bounded delays, then fail the deploy job if no
attempt succeeds. Retries use the same artifact name and overwrite a partial or
ambiguous prior attempt. This does not change security or rollout gates and
requires no caller input migration.

Validation reusables perform an explicit post-checkout integrity check for the
expected SHA, clean worktree and caller-declared required paths. If only tracked
files are missing, `checkout-integrity` makes one bounded attempt to disable
stale sparse-checkout state and materialize the expected SHA, then verifies the
workspace again. The repair receives the workflow's short-lived
`github.token` only through the subprocess environment, removes token
variables from that environment, and never persists Git credentials. If the
workflow has no token, repair fails before any fetch. Dirty, mismatched or
unrecoverable workspaces identify the runner and workspace in a sanitized
summary and stop before consumer validation. Runner recovery, registration and
host-wide serialization remain owned by `optimizr-infra-ops`.

The generic static-lint and dependency-policy workflows derive the tracked
files they consume from the checkout index and validate those paths before
running their scanners. This prevents a partial persistent checkout from
being reported as a clean scan; the derived path set is bounded to 256 entries.

Static lint reads the lowercase JSON diagnostic fields emitted by pinned
actionlint 1.7.12. Its exact unsupported `concurrency.queue` diagnostic is
accepted only at a file/line/column already approved by the companion queue
validator. Raw diagnostics remain in the evidence; unrelated diagnostics,
unknown JSON schemas and fatal tool exits remain blocking. Residual diagnostics
also block a tool result that incorrectly reports success. Caller inputs,
permissions and runner selection are unchanged.

The VPS deploy reusables delegate their per-job Docker and runner cleanup to
[`docker-prune-safe`](.github/actions/docker-prune-safe/action.yml). The
`run_prune` and `image_age_threshold` inputs remain backward-compatible. The
cleanup reports disk and Docker usage before and after the operation, prunes
containers, untagged/old images, build cache, and stale runner temp files, and
never prunes volumes or networks. The deploy workspace is cleaned after every
attempt, including when Docker pruning is enabled. Backup rotation, persistent
volume cleanup, and runner installation/version retention remain operational
responsibilities of `optimizr-infra-ops`.

To prevent scheduled host Docker cleanup (`ops-daily-cleanup` /
`runner-docker-cleanup`) from untagging or pruning images pulled or built mid-deploy,
both VPS deploy reusables also hold a shared `flock -s` lock on the optional
`host_cleanup_lock_path` input (default `/var/lib/optimizr/runner-cleanup/cleanup.lock`)
from before image pull/build until an `if: always()` release step after
deployment-manifest recording. Parallel deploys share the lock without blocking
each other, while exclusive host cleanup (`flock -n`) skips while any deploy
holds it. After a job releases its own shared lock, `docker-prune-safe` runs global
Docker prune only if it acquires a non-blocking exclusive lock (`flock -x -n`)
on `host_cleanup_lock_path`; if another deploy or host cleanup is active, global
prune is skipped with a `::notice::` without failing the deploy, while any deploy
starting during an active prune waits on `flock -s -w`. If `flock`
is unavailable, `host_cleanup_lock_path` is empty, the lock directory does not
exist or is not writable, or the bounded 600s wait expires, the acquire step emits a
`::warning::` and continues without failing the deploy. Rollback: pass
`host_cleanup_lock_path: ""` from a caller or revert the lock acquire/release
steps in `_vps-self-hosted-deploy.yml` and `_vps-monorepo-deploy.yml`.

The VPS deploy reusables also keep secret-free deploy snapshots bounded under
`/opt/optimizr/backups/<service>/deploys`. The default policy skips snapshot
creation when a dry run shows no deployable change, then retains the newest
snapshot while applying count, age, and total-byte caps through additive
inputs.

Workspace cleanup validates the exact absolute workspace, refuses root or
symlinked paths, runs first as the runner user, and only attempts `sudo -n` as
a non-interactive fallback. An unavailable privilege escalation emits a
warning rather than prompting for a password or changing the deployment result.

## Organization boundary

`optimizr-actions` is the source of truth for portable reusable workflows, composite actions, validation contracts and deploy-evidence schemas. `optimizr-infra-ops` owns VPS provisioning, runner registration, operational users and permissions, canonical server paths, runbooks and adoption tracking.

The staged migration and current drift inventory are documented in [`docs/ACTIONS_CONSOLIDATION.md`](docs/ACTIONS_CONSOLIDATION.md). Existing compatibility paths in `optimizr-infra-ops` remain until all consumers have migrated and rollback has been validated.

## Capability catalog

The machine-readable public capability inventory is stored in
[`catalog/capabilities.json`](catalog/capabilities.json). It discovers reusable
workflows under `.github/workflows/_*.yml`, composite actions under
`.github/actions/*/action.yml`, and canonical files beneath `templates/`.

Regenerate or verify it with:

```powershell
python -m scripts.capability_catalog.generate
python -m scripts.capability_catalog.generate --check
```

The first catalog slice records deterministic source digests and intentionally
marks detailed capability metadata as `unclassified`. Runner compatibility,
trust boundaries, evidence, migration, rollback, and limitations are completed
by the profiles/documentation slice tracked in issue #114.

## Validation

Run the repository regression suite with:

```powershell
python -m unittest discover -v
```

For a branch and environment preflight followed by the canonical local
validation sequence, run:

```powershell
python -m scripts.dev.preflight validate
```

See [`docs/DEVELOPMENT_WORKFLOW.md`](docs/DEVELOPMENT_WORKFLOW.md) for the
isolated-worktree, review and consumer-rollout checkpoints.

The portable local validation contract and Fiscal preset are documented in [`docs/LOCAL_VALIDATION.md`](docs/LOCAL_VALIDATION.md) once released.

The canonical semantic-release configuration emits an organization-compliant `:bookmark_tabs: chore(release): <version> [skip ci]` commit subject.

The organization-wide `[skip-tests]` event mapping, caller-level reusable guard,
production invariants, and canonical PR workflow templates are documented in
[`docs/CI_SKIP_CONTRACT.md`](docs/CI_SKIP_CONTRACT.md).

## Security gates

The portable [`security-gate`](.github/actions/security-gate/action.yml) action and [`_security-gate.yml`](.github/workflows/_security-gate.yml) reusable run the same blocking Trivy policy on GitHub-hosted or trusted self-hosted runners. The VPS deploy reusables require filesystem validation before synchronization and built-image validation before rollout, so `[skip-tests]` cannot become a deploy without security validation.

Actionable image findings may enter one bounded pull, rebuild and rescan cycle through [`security-rebuild`](.github/actions/security-rebuild/action.yml). The final security enforcement remains before rollout, and failed remediation leaves the currently running known-good stack unchanged.

Inputs, exception policy, sanitized classification outputs, remediation evidence, runner requirements, billing-outage operation, migration, and rollback are documented in [`docs/SECURITY_GATE.md`](docs/SECURITY_GATE.md). The proposed cross-repository remediation-window contract is in [`docs/superpowers/specs/2026-07-30-security-remediation-windows-design.md`](docs/superpowers/specs/2026-07-30-security-remediation-windows-design.md); it is design-only until reviewed.

Repository dependency changes remain owned by Dependabot. The governed native auto-merge reusable and consumer template are documented in [`docs/DEPENDABOT_SECURITY_AUTOMERGE.md`](docs/DEPENDABOT_SECURITY_AUTOMERGE.md). The workflow enables auto-merge only for verified eligible updates and relies on protected-branch checks before GitHub performs the merge.

Organization adoption drift, including missing Dependabot and canonical deploy callers, is documented in [`docs/ORG_ADOPTION_AUDIT.md`](docs/ORG_ADOPTION_AUDIT.md).

## Security

Report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md). Do not open public issues containing secrets, host details, customer data, or proof-of-concept material that could expose production systems.

## License status

The project is publicly visible, but an open-source license has not yet been selected. No permission to reproduce, distribute, modify, or sublicense the code is granted beyond rights that GitHub's Terms of Service provide for viewing and forking. This status will be replaced only after the copyright and licensing decision is reviewed.
