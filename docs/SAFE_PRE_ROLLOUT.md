# Safe pre-rollout migration contract

`_vps-monorepo-deploy.yml@v1` keeps its existing behavior by default. The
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

Captured subprocess output is used only to recognize a small set of transient
container-conflict messages for bounded retry. Raw stdout/stderr is not
returned or printed by `run_safe_sequence`; failure messages remain generic so
command diagnostics cannot leak through the pre-rollout CLI.

For an existing deployment without a compatible manifest, the owner must
bootstrap from the separately verified last-good release `b2bcbb6f` and
attest its schema and revocation-aware capability before enabling this mode.
This repository does not perform that production bootstrap.

Rollback commands must consume `LAST_GOOD_SERVICE_IMAGES_JSON`; caller-owned
commands should use only the supplied service-to-digest mapping. Keep the
stateless allowlist limited to services whose migration/rollback behavior has
been reviewed. Do not enable the opt-in until the caller supplies and tests all
commands. Legacy inputs and workflow behavior remain unchanged.

# Failure diagnostics

`run_safe_sequence` writes a JSON diagnostic to stderr for each failed command attempt. It includes the phase, exit code, whether each stream contained output, and fixed signal labels recognized in each stream. Raw output, command text, environment values and manifest contents are never included. Unknown output is represented by stream presence only. Retry detection still uses the captured output internally. Guard and migration failures stop before rollout. Rollout and health failures retain the existing rollback behavior. Revert this change to restore the previous diagnostic behavior.
