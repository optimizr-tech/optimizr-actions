# Codex Cloud environment checklist

Use one environment per service repository. Keep service-specific installation
in that repository's `.codex/setup.sh`; add a matching devcontainer when it
provides a useful local development entry point. This repository owns the
checklist, not the service toolchains or environment credentials.

## Repository preparation

- [ ] Pin the toolchain to the versions used by the repository's CI and lockfiles.
- [ ] Make `.codex/setup.sh` repeatable, fail on errors, and avoid production
  endpoints, migrations against shared databases, and deployments.
- [ ] Install test dependencies using the repository's locked commands. Use
  disposable databases and brokers for integration tests.
- [ ] If Docker is available and both `GHCR_READ_TOKEN` and `GHCR_USERNAME` are
  supplied, use `docker login ghcr.io --password-stdin`. Disable shell tracing
  around credentials. Never print them or store them in source, logs, images,
  or persistent Docker configuration. Use a temporary `DOCKER_CONFIG` and
  remove it on exit. Pull required private images during setup if needed.
- [ ] Test the actual private image pull when access is required. Network-secret
  placeholders may be transformed by registry clients before reaching the proxy.
  If authentication fails, record the failure and check supported credential
  delivery with the environment owner. Do not silently switch to a plain variable.
- [ ] Verify setup syntax, repeated execution, missing Docker and missing
  credentials. Run the full repository gate and record skipped checks.

## Cloud settings and owner review

- [ ] Select only the intended Git repository and verify the checkout and Git
  permissions. Remove unrelated repository access.
- [ ] Disable unrestricted public internet. Enable only required package manager
  domains and add exact hosts needed for Git, image registries and their verified
  download endpoints. Review the resulting allowlist and test denied access to
  an unrelated domain.
- [ ] Store credentials in the Cloud vault as **network secrets**, restricted
  to the required destinations, such as `ghcr.io` where supported. Use a
  read-only token with access only to required packages. Keep credentials out
  of prompts, commits and logs.
- [ ] Configure the install script to invoke the versioned setup script. Review
  startup instructions, publish or republish the environment, and start a new
  task to verify the actual settings and required image pulls.
- [ ] Verify tool versions, repository access and the complete gate in that new
  task. Record the commit SHA, results, skips and remaining restrictions.

Repository files do not apply Cloud network policy, repository permissions or
vault settings. These require owner configuration and verification in Cloud.
See the [Cloud environment guide](https://learn.chatgpt.com/docs/environments/cloud-environments)
for current settings and network-secret behavior.
