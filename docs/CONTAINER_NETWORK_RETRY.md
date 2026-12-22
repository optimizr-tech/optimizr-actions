# Container registry network retry

`_container-build-publish.yml`, `_container-candidate-promote.yml`, and the
composite action `resolve-image-manifest` retry registry network operations
that fail with a transient DNS/egress signature, with a short exponential
backoff and a hard attempt cap.

## Problem

On 2026-10-22 saturated self-hosted runners lost DNS/egress for a few seconds:
an `optimizr-payment` run (39767142672) failed with `no route to host` while
reaching GHCR and `optimizr-monitoring` failed with
`Could not resolve host: github.com`. A single attempt turned a seconds-long
blip into a failed release that needed a manual rerun.

## Contract

| Input | Type | Default | Meaning |
| --- | --- | --- | --- |
| `network_retry_attempts` | number (string for the composite action) | `3` | Maximum attempts per registry network operation (1-5). `1` disables retry. |
| `network_retry_backoff_seconds` | number (string for the composite action) | `5` | Backoff base; the delay after attempt *n* is `base * 2^(n-1)` seconds, capped at 60 (defaults: 5 s, then 10 s). Range 0-30. |

No output, secret, or permission changes. Invalid values fail the validation
step before any registry call.

Covered operations:

| Workflow / action | Operation |
| --- | --- |
| `_container-build-publish.yml` | initial and refresh `docker/login-action` (one retry sequence via `docker login --password-stdin`), quarantine `imagetools inspect` (index, SBOM, provenance), `docker pull` of the quarantine digest, `imagetools create` promotion |
| `_container-candidate-promote.yml` | `docker/login-action`, candidate `imagetools inspect` (index, SBOM, provenance), `docker pull` of the candidate digest, `imagetools create` promotion |
| `resolve-image-manifest` | `docker pull` of every Compose service image |

The build and promotion jobs in `_container-build-publish.yml` pre-pull their
pinned multi-platform BuildKit image through the retry wrapper and check that
the local RepoDigests entry matches the immutable reference. They then create
a uniquely named `docker-container` builder from that local digest before
calling `setup-buildx-action` with the same name and image. At the pinned action
SHA, the bundled `@docker/actions-toolkit` version is `0.100.0` (from the
action's `yarn.lock`). The source at that SHA checks whether the named builder
exists and only calls `Docker.pull(image)` when it does not exist and no
endpoint was supplied. The precreated builder therefore bypasses the action's
second pull while the action still installs Buildx CLI for runners that do not
already have it. Both steps set `cleanup: false`; an unconditional final step
removes the uniquely named builder. The source and bundled version are recorded
at [`docker/setup-buildx-action` SHA `f87e5991`](https://github.com/docker/setup-buildx-action/blob/f87e5991a6d7451dcb8d9637bfbc97413f497069/src/main.ts)
and its [`yarn.lock`](https://github.com/docker/setup-buildx-action/blob/f87e5991a6d7451dcb8d9637bfbc97413f497069/yarn.lock).

The BuildKit image is immutable, so bootstrap does not fall back to the
mutable Docker Hub `buildx-stable-1` tag. The create/inspect/remove sequence
was also exercised with Docker 29.9.2 and Buildx v0.31.0 using the cached
digest in this environment.

The offline contract test models the pinned action's `builderExists` branch:
after the retry-wrapped pre-pull succeeds, the simulated registry becomes
unavailable; because the named builder already exists, the action path does
not request a second pull. Static assertions tie that condition to both
publisher jobs' precreated builder name and confirm they omit `endpoint`.

Promotion itself only manipulates registry manifests: a local
`imagetools create --dry-run` succeeded with the Docker driver and needs no BuildKit
container. The workflow keeps `setup-buildx-action` in promotion because
`runner_json` accepts caller-provided runners and there is no contract that
their Buildx CLI is preinstalled. This preserves existing runner support while
the pinned pre-pull makes its builder bootstrap retryable. The persistent
per-runner builder and trust-profile proposal remains separate in issue #344.

The repository has six `setup-buildx-action` uses in three reusable workflows:
four in `_container-build-publish.yml` (CLI bootstrap and named builder for
build and promotion), one in
`_container-candidate-promote.yml`, and one conditional setup in
`_docker-compose-validate.yml`. Only the publisher jobs are changed here. The
candidate revalidation and Compose validation workflows remain
unchanged because their runner contracts and triggering failure were not part
of this fix.

All wrapped commands go through `scripts/container_release/retry_network.py`.
The tag-to-digest read-after-write check keeps its own bounded retry in
`verify_published_digest.py`; HTTP `401` refresh during `export-then-push`
stays in `push_oci_layout.py`.

Not covered on purpose: the BuildKit build itself (`docker/build-push-action`).
Retrying a build would rerun the whole build and change the meaning of
`steps.build.outcome`; use the job rerun for that. BuildKit image bootstrap is
covered by the pinned pre-pull above.

## Classification and failure modes

Each failure is classified from the command output. Only `transient` is
retried; everything else fails closed on that attempt.

| Classification | Signatures (case-insensitive, examples) | Behavior |
| --- | --- | --- |
| `permanent` | `unauthorized`, `denied`, `401`, `403`, `forbidden`, `manifest unknown`, `name unknown`, `not found`, `invalid reference format` | Fail immediately; never retried. Wins over any transient signature in the same output. |
| `transient` | `no route to host`, `network is unreachable`, `could not resolve host`, `temporary failure in name resolution`, `no such host`, `i/o timeout`, `net/http: timeout awaiting response headers`, `TLS handshake timeout`, `context deadline exceeded`, `connection reset by peer`, `connection refused`, `unexpected EOF`, `502/503/504`, `429`/`toomanyrequests` | Warning annotation, backoff, retry up to `network_retry_attempts`. |
| `unclassified` | anything else | Fail immediately; an unknown failure is never masked by repetition. |
| `transient_exhausted` | transient on every attempt | Fail with the command's exit code. |
| `retry_disabled` | login failed and `network_retry_attempts` is `1` | Fail; the login-action failure is not swallowed. |

The final failure is an `::error title=Registry network operation failed::`
annotation naming the operation, classification, attempt count, and exit code.
A recovery after a retry emits a `::notice`.

Safety properties:

- commands run without a shell; standard output is buffered and written (to
  stdout or `--stdout-file`) only after a successful attempt, so evidence files
  never contain partial output from a failed attempt;
- the registry password is passed on stdin from an environment variable
  (`--stdin-env`), never in argv or logs;
- the login keeps `docker/login-action` (same SHA pin) as the first attempt.
  The step is `continue-on-error` and an unconditional follow-up step runs only
  when it failed: it retries `docker login` for the remaining budget or fails
  the job. The login-action post step still logs out at the end of the job;
- digest, attestation, security, and promotion gates are unchanged; a retried
  operation must still produce the same immutable digest.

## Migration and rollback

No caller change is required; the default (3 attempts) applies on the next
`v1` resolution. A successful first attempt behaves exactly as before.

- Caller opt-out: pass `network_retry_attempts: 1` (composite action:
  `network_retry_attempts: "1"`). Behavior is then single-attempt, as before,
  apart from the classified error annotation.
- Reusable rollback: revert this change. Callers that set either new input
  would then fail on an unknown input, so remove the input from callers first.
