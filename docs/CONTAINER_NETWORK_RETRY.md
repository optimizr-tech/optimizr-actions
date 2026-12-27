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

The build job in `_container-build-publish.yml` pre-pulls its pinned
multi-platform BuildKit image through the retry wrapper and checks that the
local RepoDigests entry matches the immutable reference. It creates a uniquely
named `docker-container` builder from that digest, then calls
`setup-buildx-action` with the same name and image. Buildx CLI is pinned to
`v0.31.0` for both steps. Neither setup step changes the runner's global
current builder, and `docker/build-push-action` receives the named builder
explicitly. Matrix jobs that share a runner HOME therefore select their own
builder even when they overlap.

The pinned `setup-buildx-action` SHA `f87e5991` bundles
`@docker/actions-toolkit` `0.100.0` according to its `yarn.lock`. Its source
checks whether the named builder exists and only calls `Docker.pull(image)` if
it does not exist and no endpoint was supplied. The precreated builder skips
that action-level pull. Buildx v0.31.0's `docker-container` driver still calls
Docker Engine `ImagePull` when creating a builder; if that request fails, it
checks the local image and continues when the pinned image digest is present.
The retry-wrapped pre-pull supplies that local image. The source references are
[`setup-buildx-action/src/main.ts`](https://github.com/docker/setup-buildx-action/blob/f87e5991a6d7451dcb8d9637bfbc97413f497069/src/main.ts),
its [`yarn.lock`](https://github.com/docker/setup-buildx-action/blob/f87e5991a6d7451dcb8d9637bfbc97413f497069/yarn.lock),
and [`buildx v0.31.0/driver/docker-container/driver.go`](https://github.com/docker/buildx/blob/v0.31.0/driver/docker-container/driver.go).

The promotion job only creates registry manifests, so it sets up the same
pinned Buildx CLI with the built-in `docker` driver. It does not pull or start
a BuildKit container. This keeps support for caller-provided runners that do
not have Buildx preinstalled. The persistent per-runner builder and
trust-profile proposal remains separate in issue #344.

The driver failure path is covered by
`tests/test_buildx_driver_offline_fallback.py`, which executes the actual
Buildx v0.31.0 CLI against a fake Docker Engine API on a Unix socket. The API
returns 503 for `ImagePull`, reports the pinned digest in `ImageInspect`, then
rejects container creation intentionally. Buildx logs show it selects the
local image and proceeds to container creation. This avoids both the shared
daemon and a real registry; it verifies the driver's fallback, not the network
behavior of a hosted or self-hosted runner.

The offline action contract test models the pinned action's `builderExists`
branch. Static workflow assertions tie that condition to the build job's
precreated builder name and confirm it omits `endpoint`; the driver integration
test separately exercises Buildx's `ImagePull` failure and local-image
fallback.

The repository has five `setup-buildx-action` uses in three reusable workflows:
three in `_container-build-publish.yml` (CLI bootstrap and named builder for
build, plus CLI setup for promotion), one in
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
