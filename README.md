# Optimizr Actions

Reusable GitHub Actions workflows and composite actions for Optimizr services.

## What it is

This repository is the source of truth for portable CI, security, release,
deployment validation, and evidence contracts. Service repositories keep their
own secrets, product checks, Compose lifecycle, and production configuration.

## Use a reusable workflow

Call a workflow at the floating `v1` compatibility tag. This example runs only
on a trusted push to `main`; choose runner labels allowed by the organization
and the consuming repository.

```yaml
name: Python validation
on:
  push:
    branches: [main]
jobs:
  tests:
    uses: optimizr-tech/optimizr-actions/.github/workflows/_python-uv-test.yml@v1
    with:
      runner_json: '["self-hosted","Linux","local-docker"]'
      self_hosted_mode: trusted-main
```

The called workflow's inputs and defaults are defined in its source file. Keep
third-party actions pinned to immutable SHAs. A change published under `v1`
must preserve existing callers' inputs, outputs, permissions, and defaults.

## Test

Run the repository suite:

```powershell
python -m unittest discover -v
```

Run the canonical local preflight and validation sequence:

```powershell
python -m scripts.dev.preflight validate
```

See [local validation](docs/LOCAL_VALIDATION.md) for presets and prerequisites.

## Release and deployment

This repository supplies reusable contracts; it does not deploy consumer
services directly. Consumer repositories own deployment configuration and
production approvals. Review the [deployment manifest contract](docs/DEPLOY_MANIFEST.md),
[security gate](docs/SECURITY_GATE.md), and
[self-hosted resource policy](docs/SELF_HOSTED_RESOURCE_POLICY.md).

The `v1` tag is advanced only after its main-branch validation succeeds. The
tag workflow's push paths cover workflow, action, template, preset, script,
catalog, test, and CI-tooling changes. README and documentation-only changes
do not match those paths and do not move `v1`.

## Documentation

- [Development and review workflow](docs/DEVELOPMENT_WORKFLOW.md)
- [Reusable workflow consolidation](docs/ACTIONS_CONSOLIDATION.md)
- [Semantic release](docs/SEMANTIC_RELEASE.md)
- [Security reporting](SECURITY.md)
- [Capability catalog](catalog/capabilities.json)
- [Workflow behavior notes](docs/README_DETAILS.md)
- [Generic service supervision prompt](docs/SERVICE_SUPERVISION_PROMPT.md)
- [Codex Cloud environment checklist](docs/CODEX_CLOUD_ENVIRONMENTS.md)

The supervision prompt is a generic template. Keep service, host, customer, and
credential details out of the public repository.

## Help

For reusable workflow contracts, open an issue in this repository without
including credentials, customer data, host details, or production
configuration. Consumer-specific setup and operational questions belong with
the service repository owner or InfraOps.
