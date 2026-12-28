# Reusable workflow behavior

This page collects implementation details that used to live in the root README.
The reusable workflow and action files remain the contract source of truth.

## Validation and evidence

- Validation jobs check the requested revision and required tracked paths before
  consumer checks. A missing tracked file may receive one bounded checkout
  repair; dirty or mismatched workspaces stop before validation.
- Static lint and dependency policy derive their inputs from the checkout's
  tracked files, so a partial workspace is not reported as a clean scan.
- Deploy jobs retain logs from failed one-shot Compose services.
- Required security evidence uploads retry up to three times with bounded
  delays; the deployment fails if all attempts fail.
- The blocking security gate stays before rollout. See
  [security gate](SECURITY_GATE.md) for inputs and rollback.

## Deployment safeguards

- Deploy reusables record a sanitized service-image manifest and apply bounded
  retention to deploy snapshots.
- Workspace cleanup validates its target and uses non-interactive privilege
  escalation only as a fallback.
- Global Docker cleanup is guarded against overlapping deploys. When the
  configured host cleanup lock cannot be acquired, global cleanup is skipped
  with a notice. The workspace cleanup can still run.
- Persistent-volume cleanup, backup rotation, runner registration, and host
  paths remain owned by InfraOps; this repository does not publish those
  environment-specific values.

See [deployment manifests](DEPLOY_MANIFEST.md),
[self-hosted resource policy](SELF_HOSTED_RESOURCE_POLICY.md), and
[development workflow](DEVELOPMENT_WORKFLOW.md) for the full contracts,
migration notes, and rollback guidance.

## Compatibility

Consumers use `@v1` for compatible updates. Inputs, outputs, permissions,
runner requirements, failure modes, and rollback must be reviewed before a
change is published. The release workflow validates the main revision before
moving the compatibility tag.
