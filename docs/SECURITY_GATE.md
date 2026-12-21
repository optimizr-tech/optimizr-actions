# Billing-independent security gate

The Optimizr security gate provides one blocking Trivy contract for GitHub-hosted and trusted self-hosted Linux runners. A billing marker such as `[skip-tests]` may select the self-hosted path, but it must not remove security validation.

## Security invariant

A production rollout is permitted only after:

1. the exact candidate commit passes a filesystem, configuration, and secret scan;
2. every Docker Compose image selected for rollout passes an image scan;
3. the vulnerability database is present and within the accepted age;
4. every applied exception is owned, justified, compensated, scoped, and unexpired;
5. evidence is written for the exact commit and immutable image identity.

The reusable VPS deploy workflows enable the gate by default. They perform the filesystem scan before `rsync`, build local services, pull declared runtime images with `docker compose pull --ignore-buildable`, resolve immutable image IDs, and only then invoke the image scans and `docker compose up`.

### Scan ownership

The filesystem source gate owns configuration analysis: it runs Trivy
`vuln,misconfig,secret` against the candidate repository before synchronization.
The image gate owns runtime packages and secrets: it runs only `vuln,secret`
against each immutable candidate image. Image layers can contain archived tools,
examples, or development Dockerfiles that are not the deployment configuration;
those files are deliberately evaluated at their source by the filesystem gate,
not reclassified as an effective runtime misconfiguration by the image gate.

## Standalone reusable workflow

### GitHub-hosted runner

```yaml
jobs:
  security:
    uses: optimizr-tech/optimizr-actions/.github/workflows/_security-gate.yml@v1
    with:
      runner_json: '["ubuntu-latest"]'
      scan_type: fs
      scan_ref: .
      severity: HIGH,CRITICAL
```

### Trusted self-hosted runner

```yaml
jobs:
  security:
    if: contains(github.event.head_commit.message, '[skip-tests]')
    uses: optimizr-tech/optimizr-actions/.github/workflows/_security-gate.yml@v1
    with:
      runner_json: '["self-hosted","Linux","security"]'
      scan_type: fs
      scan_ref: .
      severity: HIGH,CRITICAL
```

The deployment job must depend on the applicable hosted or self-hosted job and must never accept both paths as skipped.

The `security-gate` composite provisions Python 3.14 before running its
controlled Trivy and evidence helpers. This removes reliance on the runner's
system `python3`; consumers do not need to add a separate Python setup step.

### Trivy cache lifecycle

All Trivy-based composites and reusable workflows default to
`cache_scope: shared`. It reuses only the versioned Trivy vulnerability database
within the same persistent runner cache home; scan-result caches remain
repository-scoped. Callers that require a separate database cache can explicitly
set `cache_scope: repository`.

Shared scope is intended for trusted jobs on persistent self-hosted runners. It
does not reuse data across runner hosts. A shared cache on an ephemeral hosted
runner disappears with that job. Reusable workflows force repository scope when
`self_hosted_mode=ephemeral-pr`, even if a caller requests `shared`. Untrusted
pull request code must not run on persistent runners.

Compatibility and rollback: no inputs or outputs are removed. The default
changes only when callers omit the scope; callers explicitly using `repository`
keep their existing behavior. Set `repository` in the caller to restore the
previous database isolation. This change does not migrate or delete existing
repository-scoped databases, and this PR does not move the public `v1` tag.
In shared mode, each repository holds an exclusive lock for its scan-result
cache. A short version-specific setup lock coordinates cache preparation and
refresh decisions, then is released before scans. DB refreshes take an
exclusive version-specific DB lock; scans hold that lock in shared/read mode
and pass `--skip-db-update`, so different repositories can scan concurrently
without racing DB writes.

Trivy DownloadedAt timestamps may contain nanosecond fractions; the cache
parser truncates them to Python's six-digit microsecond precision and
normalizes timezone offsets to UTC before evaluating database freshness.

A stale or malformed shared DB is rebuilt under the
exclusive lock. Existing repository-scoped DBs are not moved or deleted when a
caller opts in. Shared version retention checks both setup and DB locks before
removing an old DB; tiny version lock files are left in place deliberately to
avoid unlink races. Platforms without Python `flock` support retain old shared
DB versions rather than deleting a cache that could be active. The runner must
provide `flock` (util-linux); missing shell-lock support fails closed.

The setup action's binary download cache remains job-isolated; it is separate
from the vulnerability database and is disabled for the compatibility scanner
to avoid maintaining a second database cache. All reusable security workflows
and deploy/container workflows expose an additive scope input, defaulting to
`repository`, so existing callers keep their behavior until they explicitly
opt into `shared`.

## Deploy integration

`_vps-self-hosted-deploy.yml` and `_vps-monorepo-deploy.yml` expose these additive inputs:

| Input | Default | Meaning |
|---|---:|---|
| `security_require_image_scan` | `true` | Require at least one Compose image and scan it before rollout. |
| `docker_mode` | `sudo` | Local Docker access for deploy lifecycle, image transport, security rebuild, prune, and manifest: `direct` uses the runner's Docker group, `sudo` uses non-interactive sudo, and `auto` preserves the sudo-compatible fallback. |
| `security_severity` | `HIGH,CRITICAL` | Severities that block deployment. |
| `security_ignore_unfixed` | `false` | Deprecated compatibility input; only the retry action's narrow `compatibility_allowed=true` result can use it. |
| `security_exceptions_file` | empty | Optional Optimizr exception-policy JSON path. |
| `security_trivy_version` | `v0.74.0` | Controlled Trivy version. |
| `security_trivy_cache_scope` | `shared` | Reuse the versioned Trivy DB on the persistent runner cache home (default); set `repository` to keep caches isolated per repository. |
| `security_db_max_age_hours` | `30` | Maximum accepted database download age. |
| `security_rebuild_retry_enabled` | `true` | Permit one deterministic pull, rebuild and rescan for actionable image findings. |
| `security_rebuild_retry_no_cache` | `true` | Disable the build cache during the bounded remediation retry. |
| `build_no_cache` | `false` | Self-hosted deploy only: explicitly rebuild all Compose images without cache. Normal deploys reuse Docker layers. |
| `recreate_services` | empty | Self-hosted deploy only: explicitly recreate the listed Compose services after synchronization when bind-mounted configuration changed; uses `--no-deps --force-recreate --no-build` and never removes volumes. |
| `services_build_no_cache` | `false` | Monorepo deploy only: explicitly rebuild the services listed in `services_build` or `services_build_optional` without cache. |
| `deploy_timeout_minutes` | `30` | Bounded deployment job timeout; accepted values are 30 through 120 minutes. The monorepo reusable keeps `timeout_minutes` as a compatibility alias when this is `0`. |
| `security_rebuild_services` | empty | Self-hosted deploy only: whitespace-separated required Compose services for the remediation rebuild; empty preserves the all-buildable default. |

The filesystem gate has no bypass input and always runs before the deploy workflow mutates the target environment. A consumer that intentionally deploys configuration without a Docker image may set `security_require_image_scan: false`; this is a visible policy exception and should be reviewed in the consumer pull request.

Normal production builds keep Docker's layer cache enabled. Consumers should set
`build_no_cache: true` or `services_build_no_cache: true` only for an explicitly
approved full rebuild. Actionable image vulnerabilities use the separate
`security_rebuild_retry_no_cache` path, which is bounded to one pull, rebuild and
final scan before promotion.

Configuration-only changes to bind-mounted files do not necessarily change the
Compose service definition. Consumers that need the running service to reopen
such a file may set `recreate_services` to the reviewed service name(s). The
reusable validates each name against `docker compose config --services` and
recreates only those services without restarting dependencies or deleting
volumes. An empty value preserves the previous deployment behavior for all
existing consumers.

Before the initial image scan, both VPS deploy reusables pull every Compose service that declares an external `image:` while ignoring buildable services. This guarantees that digest-pinned sidecars and operational tools are locally available for immutable-ID discovery without replacing images built from the candidate source. A missing or unavailable declared image fails closed before rollout.

### Self-correcting local image transport

The image gate resolves the immutable Docker image ID before invoking Trivy. It
never passes an inaccessible local `sha256` reference to Trivy and never waits
for an interactive sudo ticket. The configured `docker_mode` determines the
recovery path:

1. `direct` inspects the image through the runner user's Docker access and scans
   it without privilege escalation.
2. `sudo` uses `sudo -n docker image inspect`, exports the image to a temporary
   archive, changes the archive ownership for the runner, and scans it with
   Trivy `--input`.
3. `auto` preserves standalone-action compatibility by trying `direct` and
   then the controlled `sudo` archive path.

The VPS deploy reusables default to `sudo` because their Docker lifecycle is
already controlled through non-interactive sudo. Setting `docker_mode: direct`
applies the runner's Docker-group access consistently to Compose lifecycle,
image transport, the bounded security rebuild, cleanup, and deploy-manifest
recording. Archive transport retains the
resolved immutable image ID in the evidence even though Trivy runs
unprivileged. If inspection, export, archive ownership, or identity validation
fails, the gate emits a short `failure_reason`, removes the temporary archive,
and remains fail-closed. It does not expose command stderr, host paths, or
credentials and it does not allow `security_ignore_unfixed=true` to approve a
transport or scanner error.

## Bounded automatic remediation

The deploy reusables capture the first image-gate classification without promoting the candidate. A retry is attempted only when all of the following are true:

- the image gate reports `classification=actionable_vulnerability`;
- `security_rebuild_retry_enabled` is `true`.

The classification, rather than the step outcome or conclusion, controls this
decision. The gate step uses `continue-on-error` so its sanitized outputs remain
available for diagnostics; depending on the runner result surface, an
actionable classification can therefore accompany a successful step outcome.
An actionable classification with no attempted rebuild remains an actionable
failure, never a generic `scanner_error`.

The retry calls the reviewed `security-rebuild` composite once. It pulls referenced images, builds with `--pull`, optionally disables cache, resolves the rebuilt immutable image IDs, and invokes the same security gate again. The final enforcement step is ordered before every `docker compose up` command. The effective deployment timeout is printed in the job log and is bounded to 30-120 minutes; a rejected value fails before checkout. A rebuild command that reaches its bounded execution limit publishes the sanitized `failure_reason=security_rebuild_timeout` instead of leaving a generic cancellation diagnosis.

The self-hosted reusable accepts `security_rebuild_services` to limit remediation to a reviewed set of required Compose services. An empty value retains the previous all-buildable behavior. The monorepo reusable uses its existing `services_build` and `services_build_optional` contract for the same explicit scope. Regardless of scope, a successful rebuild is never promotion evidence until the final scan completes and passes.

A successful Compose rebuild step is evidence only that Docker accepted the command; it is not evidence that a dependency or image changed. Before promotion, the reusable validates every reference as exactly `sha256:` plus 64 hexadecimal characters, then compares the sorted sets of initial and remediated immutable image IDs. A malformed set produces `gate_error`; equal non-empty sets produce `rebuild_result=no_change`, retain the initial actionable classification, and fail closed without rollout. This makes immutable external-image retries explicit instead of reporting a command success as remediation.

### Retry-result action contract

`security-retry-result` is an internal portable composite used by both deploy
reusables. It accepts the initial/retry/final step outcomes and classifications,
the caller's retry policy, and newline-separated immutable ID sets from before
and after the retry. Its outputs are `initial_result`,
`rebuild_attempted`, `rebuild_result`, `final_result`, and `passed`.
`rebuild_result` remains additive evidence: `passed`, `failed`, `skipped`, or
`no_change`. `passed=true` is emitted only for a non-empty changed ID set whose
final gate succeeded with `clean` or `unfixed_warning`. The additive
`compatibility_allowed` output is true only when the final result is an
unfixed-only warning with no fixable, misconfiguration or secret findings, or
when the explicitly documented no-change rebuild case retains an actionable
vulnerability and no misconfiguration or secret findings. An initial step outcome
of `success` is accepted only with one of those two passing classifications and
a valid non-empty initial image set; missing or contradictory data fails closed.

The action returns non-zero for every non-promotable state, but the calling
step uses `continue-on-error` so its sanitized outputs are retained in the
deployment manifest. The immediately following enforcement step still fails
the job, so this does not downgrade the security policy. To roll back the
contract, pin a consumer to the prior reviewed `optimizr-actions` commit or
move governed `v1` only after release validation; do not bypass the final gate.

### Source persistence

Runtime remediation does not write dependency updates back to Git. Pulling a
mutable tag or rebuilding with a fresher base can prove whether a candidate is
deployable, but that runner-local result is deliberately disposable and must
not create an unreviewed source commit.

Persistent remediation remains consumer-owned:

1. declare explicit image versions and, for production, reviewed manifest
   digests in Compose or Dockerfiles;
2. use the repository's Docker ecosystem entry in Dependabot to propose source
   updates;
3. validate the new pins with consumer contract tests and the same security
   gate;
4. merge the reviewed PR before the new artifact can become the declared
   production candidate.

When the newest upstream image still contains fixable dependencies, the gate
remains closed. A derived image or a scoped, accountable, expiring exception
requires a separate security review; the retry loop does not pretend that the
source was fixed.

Secrets, misconfigurations, malformed policies, stale databases, scanner errors and filesystem findings never receive `compatibility_allowed=true`; they remain fail-closed because rebuilding the same image inputs cannot safely correct them. A failed retry leaves the currently running known-good deployment unchanged. Both VPS deploy reusables require this explicit output in addition to `security_ignore_unfixed=true`, so a secret, misconfiguration or scanner error cannot reach rollout through the compatibility branch.

The `security-gate` action preserves `result=passed|failed` for `v1` compatibility and adds sanitized outputs:

- `classification`: `clean`, `actionable_vulnerability`, `unfixed_warning`, `misconfiguration_detected`, `secret_detected` or `scanner_error`;
- `fixable_vulnerability_count`;
- `unfixed_vulnerability_count`;
- `misconfiguration_count`;
- `secret_count`;
- `failure_reason` (empty on success; otherwise a sanitized operational code,
  such as `docker_save_failed` or `missing_flock`).

## Image remediation windows

The `security-gate` composite accepts optional `remediation_window_source_sha`
and `remediation_window_image_digest` inputs. Existing callers may omit them;
the image publisher supplies the exact source commit and Buildx digest so the
sanitized window summary is bound to the artifact in its release fragment.

Enabled evaluations require a bounded service scope and one of the supported
exposure classes: `internal`, `internet-facing`, or `privileged-boundary`.
Unknown values fail closed. `internet-facing` and `privileged-boundary`
critical findings remain ineligible, as do known-exploited or already-fixed
findings, secrets, misconfigurations, scanner errors, invalid policies, and
uncovered or overdue findings.

An `allowed_window` is not a clean scan: the security gate retains
`result=failed` and `classification=actionable_vulnerability`. The image
publisher may authorize promotion only when every blocking finding is covered,
the immutable scan reference matches the candidate digest, the source SHA and
policy digest are valid, and no rejected, overdue, unmatched, reintroduced, or
operational failure is reported. Per-image evidence distinguishes an accepted
security gate from publication authorization: a non-publishing clean scan may
pass the gate, but only a `push: true` run can authorize promotion. Evidence
records the decision and counts without copying finding details. The feature is
disabled by default and cannot be enabled for a non-publishing build.

## Exception policy

Exceptions use JSON so they can be validated with the Python standard library before Trivy receives a generated `.yaml` ignore document.

Consumers continue to provide `expires` as `YYYY-MM-DD`; the generated Trivy document renders that date as `expired_at` at `23:59:59Z` so the source policy remains date-only while Trivy receives an RFC3339 timestamp.

```json
{
  "version": 1,
  "vulnerabilities": [
    {
      "id": "CVE-2026-0001",
      "owner": "platform-security",
      "statement": "The vulnerable endpoint is not reachable in this deployment",
      "compensating_control": "The edge proxy blocks the affected route",
      "expires": "2026-08-19",
      "targets": ["registry.example/app:candidate"],
      "purls": ["pkg:apk/alpine/example@1.0"]
    }
  ]
}
```

Required fields are `id`, `owner`, `statement`, `compensating_control`, `expires`, and `scan_types` (defaulting to `image` for backward compatibility). An `image` exception must have a non-empty `targets` array of immutable image IDs or a non-empty `lineage_digests` array; an `fs` exception must have non-empty exact `paths` and must not target an image ID. `paths` and `purls` remain exact scopes for image exceptions. A lineage-scoped exception must include exact `purls`; it matches only when the current image exposes one of the reviewed full `sha256:` lineage digests through `org.opencontainers.image.base.digest` or a published `RepoDigest`. Mutable tags, partial digests and wildcard lineage values are rejected. Exact local image-ID exceptions remain backward compatible. `*` in `targets` may be used only when a repository-wide exception is deliberately approved. Expired or malformed entries fail the gate; they are never silently ignored.

The gate keeps the complete Trivy report for evidence, then applies the active exception policy to the blocking report by exact finding ID plus `paths`/`purls` when those scopes are present. This is intentional: Trivy 0.70's native line-oriented ignorefile cannot enforce the JSON policy's path and PURL boundaries for misconfigurations. A finding with the same ID in another path or package therefore remains blocking.

### Complete active image-set validation (opt-in)

The `security-gate` composite accepts `active_image_ids_file` for callers that
need the complete exception document checked before any image is scanned. The
file is newline-delimited and must match the complete `image_refs` set of full
lowercase `sha256:<64 hex>` IDs; duplicate, missing, malformed, or extra
IDs fail closed. This mode requires `scan_type: image` and a non-empty
`exceptions_file`, and every `image_refs` value must itself be an immutable
image ID rather than a tag or mutable reference.

The action validates every policy entry once against that full set before the
existing per-image rendering loop. It rejects expired or malformed entries,
duplicate exception identities or scan types, wildcard/noncanonical image
targets, and targets outside the active set. Image exceptions must retain an
exact path or PURL scope; lineage exceptions also require exact PURLs.
Filesystem-only entries remain valid when scoped to exact paths, and lineage
digests remain supported. When `active_image_ids_file` is omitted, the existing
per-target `v1` behavior and defaults are unchanged. A consumer can roll back
the opt-in by removing this input; it should retain any local validator until
the runner verifies the shared contract.

For a rebuilt image whose local ID changes, the reviewed exception can therefore retain the stable parent or published digest without matching unrelated images:

```json
{
  "id": "CVE-2026-0001",
  "owner": "platform-security",
  "statement": "The reviewed rebuilt lineage carries a compensating control",
  "compensating_control": "The affected package is constrained to the reviewed runtime scope",
  "expires": "2026-08-19",
  "lineage_digests": ["sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
  "purls": ["pkg:golang/golang.org/x/text@v0.38.0"]
}
```

### Publisher complete-set exception validation

`_container-build-publish.yml` can opt in to a validation barrier before any
release digest is promoted. Set
`security_aggregate_exception_validation: true` and explicitly confirm
`security_aggregate_exception_set_complete: true`. The validator combines the
candidate matrix's exact image digests with
`security_aggregate_unchanged_images_json`, then checks every configured
exception target against that complete set. The unchanged-image array uses
`service`, an immutable `image` reference, and an optional
`security_exceptions_file` path relative to the candidate source checkout.

The barrier also rejects missing or duplicate matrix fragments, candidate SHA
or evidence mismatches, duplicate active digests, unsafe/missing policy files,
expired entries, and exception targets outside the final set. Build jobs upload
only quarantine candidate fragments; promotion jobs require the aggregate
validation artifact and a receipt matching their exact service and digest.
The feature is opt-in for existing callers. With it disabled, the publisher
still enforces the matrix-completeness and per-image evidence barrier while
retaining the existing per-image exception policy behavior.

## Evidence

Each target produces:

- a human-readable table report;
- a JSON report;
- a blocking JSON report;
- a SARIF report;
- validated database metadata;
- exception-policy metadata and digest;
- a sanitized finding summary;
- a sanitized evidence record.

The evidence record contains the repository name, exact 40-character commit SHA, scan type, target, immutable image identity and reviewed lineage digests where applicable, Trivy version, database timestamps, report hashes, severity policy, result, and timestamp. It intentionally excludes environment values, credentials, host addresses, production configuration, vulnerability descriptions and source snippets.

When deploy manifests are enabled, they also record only these remediation states: initial classification, whether rebuild was attempted, rebuild result and final classification. `security_rebuild_result` is `passed`, `failed`, `skipped`, or `no_change`; only `passed` means that changed immutable IDs passed the final security gate. Failed or unchanged remediation never replaces `last-successful.json`.

Standalone and deploy workflows upload the evidence as a GitHub Actions artifact with 30-day retention. Evidence upload uses `if: always()` so failed scans retain their reports. The two VPS deploy reusables allow at most three sequential uploads under the same artifact name; retry attempts overwrite an earlier partial or unacknowledged artifact. The upload remains blocking: if all attempts fail, the workflow reports failure and later `always()` cleanup and manifest steps still run.

If the action exits before its aggregate evidence is finalized (for example,
Trivy cannot read its configuration or initialize its database), it writes a
sanitized `security-gate-failure.json` record before exiting. The record marks
the result as failed with `classification=scanner_error`, a generic
`security_gate_execution_failed` reason, an allow-listed execution phase, and
the original exit code. It never copies scanner stderr, environment values, or
credentials. The required artifact upload remains fail-closed; this fallback
does not turn an incomplete scan into a clean result or hide an upload failure.

## Runner requirements

A self-hosted security runner must:

- execute only trusted commits already present on the protected deployment branch;
- be restricted by runner group and labels to approved repositories/workflows;
- use read-only repository permissions for validation;
- receive no production secrets in the security job;
- provide Bash, Python 3, Git, Docker/Compose, `sha256sum`, `sed`, and passwordless `sudo docker` when `docker_mode` is `sudo` or `auto` and the runner user is not in the Docker group;
- provide `flock` from the `util-linux` package before the workflow is enabled; a missing dependency is a runner-provisioning failure, not a clean scan result;
- clean workspace and temporary image archives after execution;
- preferably be ephemeral or isolated from the production runner.

The action runs Trivy as the unprivileged runner user. When Docker is only available through passwordless sudo, it saves the candidate image to a temporary archive and scans that archive without running Trivy as root. The archive is removed after each target, including transport failures.

The `supply-chain-evidence` action follows the same rule for its temporary SBOM
archive and inspect file: an exit trap removes them when either SBOM generation
or provenance writing fails, so a failed workflow does not accumulate per-image
artifacts in `runner.temp`.

Every Optimizr action installs the controlled Trivy binary below a path unique
to the workflow run, attempt, and job in `runner.temp`. Multiple runner services
may share the same operating-system user, so the setup action's default
`$HOME/.local/bin/trivy-bin` is not safe for concurrent jobs: one setup can
replace an executable while another job is scanning and produce Linux
`ETXTBSY` (`Text file busy`). The per-job path is added to `PATH` by
`scripts/security_gate/install-trivy.sh` and is disposable with the runner's
temporary data. The installer retries bounded downloads, verifies the release
tarball with SHA-256 and reuses a verified tarball from the runner cache; see
[TRIVY_INSTALL.md](TRIVY_INSTALL.md).
The repository-scoped vulnerability database cache remains separately protected
by `flock`. This is a runner provisioning concern, not a scan classification.
The composite emits `failure_reason=missing_flock` and fails closed
with an actionable installation error when the command is absent. Provisioning
must install `util-linux` (or select an image that includes it); consumers must
not bypass the lock or classify this runner failure as scanner-clean.

## Failure modes

The gate fails closed when Trivy cannot be installed, the database cannot be refreshed, database metadata is missing or stale, an exception is malformed or expired, no required image is found, an image identity cannot be resolved, the configured Docker transport cannot prepare a local image, a report cannot be written, or an unexcepted finding meets the blocking severity. Transport and rebuild failures are reported through sanitized `failure_reason` outputs; raw Docker and sudo diagnostics are not copied to evidence. A deployment timeout is bounded independently from the rebuild command, and a rebuild cancellation is surfaced as `security_rebuild_timeout` when the retry limit is reached.

An actionable initial image result may enter the one-attempt remediation path. Promotion still fails closed unless a changed set of rebuilt immutable image IDs passes the final gate. A missing image set, missing or malformed classification, unchanged image set, or failed final scan is treated as a non-promotable result; malformed data is reported as `gate_error`.

## Billing-outage operation

1. Hosted validation jobs are skipped only through the reviewed caller condition.
2. The equivalent `_security-gate.yml` job runs on the trusted self-hosted runner for the exact `main` commit.
3. Deployment requires the self-hosted gate result to be `success`.
4. The deploy reusable independently runs its own filesystem and image gates before rollout.

The last step provides defense in depth against caller condition mistakes.

## Migration

1. Remove repository-specific Trivy installation and `ALLOW_MISSING_TRIVY` behavior.
2. Replace the local fallback job with `_security-gate.yml@v1` or retain product-specific tests and let the deploy reusable own the canonical Trivy gate.
3. Keep hosted gates blocking when billing is available.
4. Confirm the caller has not disabled `security_require_image_scan` unless the deploy genuinely produces no image.
5. Confirm image discovery returns the exact candidate images.
6. Leave the bounded retry enabled unless the consumer has a documented incompatibility with pulling base images.
7. Validate artifacts contain filesystem, initial-image and any remediated-image evidence before merge.

## Rollback

Before merging, record the previous known-good `optimizr-actions` commit. If the new contract causes an operational regression, pin the consumer to that commit or move governed `v1` back to it. Do not restore a deploy path that accepts all security jobs as skipped. Failed or unchanged remediation does not mutate the running stack, and the previous `last-successful.json` remains available.

The self-hosted Trivy database cache is repository-scoped by default. In
opt-in shared mode, the DB remains runner-owned and mode `0700`, while scan
caches stay repository-scoped and version-specific `flock` locks coordinate
refreshes and concurrent reads. The Trivy executable itself is isolated per
job under `runner.temp`.
