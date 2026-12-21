# Safe pre-rollout migration contract

Both VPS deployment reusables keep their existing behavior by default. The
`safe_pre_rollout_enabled` opt-in requires the stateless service allowlist,
migration, rollback compatibility, rollout, health and rollback commands.
The migration runs after the image security gate and before service rollout.

The reusable reads `.deploy-manifests/last-successful.json`. It requires a
successful manifest, a valid deployed SHA, `migration_result: passed`, and an
immutable `service_images` entry for each allowlisted service. The rollback
guard receives `LAST_SUCCESSFUL_MANIFEST` and
`PRE_ROLLOUT_SERVICES`. The Serve caller must use this check to verify database
revision 0064 or newer and a revocation-aware application capability tied to
the manifest SHA. An unmarked legacy manifest is rejected before migration or
service changes.

The guard command must read `LAST_SUCCESSFUL_MANIFEST`; the migration command must consume `PRE_ROLLOUT_SERVICES`; and the rollback command must consume `LAST_GOOD_SERVICE_IMAGES_JSON`. The rollout command is retried at most three times, and only when its captured
output contains a recognized transient container conflict. Permanent failures
and failed health/smoke checks invoke the rollback command. That command
receives the verified mapping as `LAST_GOOD_SERVICE_IMAGES_JSON` and must
restore those exact digest references. The transaction still reports failure
after recovery so the workflow and failure manifest remain visible. If
rollback fails, the error explicitly requires operator recovery. The guard
must reject any last-good image without post-0064 revocation support. There is
no fallback to a pre-0064 image.

`_vps-self-hosted-deploy.yml` exposes the same opt-in contract. It also requires
`deploy_manifest_enabled: true`; successful safe runs automatically record
`migration_result: passed` in their manifest. The caller supplies
`safe_rollout_command` and `safe_rollback_command` to apply candidate images
and restore the verified service-to-digest mapping. The caller's
`safe_health_command`, any configured volume write probe, the primary-container
health wait, and the final running-and-healthy check all execute before the
transaction succeeds. Failure in any of those checks runs the rollback command
and leaves the workflow failed. The existing combined rollout/probe/health step
is skipped only when this opt-in is enabled.

The reusable exports `DEPLOY_PATH`, `CONTAINER_NAME`, `HEALTH_TIMEOUT`, and
Docker configuration to the safe commands. Compose-based migration, rollout,
and rollback commands must enter `DEPLOY_PATH` before invoking Compose. The
allowlist must name only reviewed stateless services. A compatible successful
manifest must already exist before enabling the transaction.

For an existing deployment without a compatible manifest, the owner must
bootstrap from the separately verified last-good release `b2bcbb6f` and
attest its schema and revocation-aware capability before enabling this mode.
This repository does not perform that production bootstrap.

Rollback commands must consume `LAST_GOOD_SERVICE_IMAGES_JSON`; caller-owned
commands should use only the supplied service-to-digest mapping. Keep the
stateless allowlist limited to services whose migration/rollback behavior has
been reviewed. Do not enable the opt-in until the caller supplies and tests all
commands. The new self-hosted inputs are additive and default to false; legacy
inputs and workflow behavior remain unchanged.
