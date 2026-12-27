# Organization Actions adoption audit

The public-repository audit reads an explicit repository allowlist stored in `ORG_AUDIT_REPOSITORIES`. Access is limited by the installation/PAT behind `ORG_AUDIT_TOKEN`; repositories are queried through metadata and contents APIs and are never cloned.

The workflow runs `scripts/org_audit/combined.py`, which preserves every existing workflow rule and adds source-backed security-automation adoption signals.

Rules detect:

- portable callers still hosted by `optimizr-infra-ops`;
- the temporary semantic-release SHA;
- first-party executable references not using governed `@v1` (internal SHA
  pins are rejected);
- third-party actions not pinned to a 40-character SHA;
- write permissions requiring least-privilege review;
- CI/deploy triggers without path filters;
- potential self-hosted pull-request execution without a governed
  `self_hosted_mode` (`metadata-pr`/`ephemeral-pr`/`trusted-main`);
- duplicated badge, commitlint and PR-validation workflows;
- prohibited caller-level `[skip-tests]` guards (directive #159);
- hosted pull-request code validation in repositories that already run
  governed self-hosted jobs (directive #159);
- missing `.github/dependabot.yml` organization configuration;
- missing governed Dependabot native auto-merge caller;
- deployment-like workflows that do not call an approved VPS deploy reusable.

The event rule reads only direct event keys under the top-level `on:` block;
event names embedded in input descriptions or expressions are not triggers.
The permission rule reports root-level write grants and write grants on local
step jobs. A job-level grant on a reusable-workflow caller is part of that
caller contract and is not classified as a broad workflow permission. The PR
metadata validator detects byte sequences consistent with common mojibake,
while allowing valid Portuguese characters such as `ÃO` in explanatory text.

`combined.py` also runs `audit_functional_duplication`, which compares the
repository surface against the canonical capability catalog and detects
avoidable local reimplementation when the canonical reusable is not called
anywhere in the repository:

- local Compose model validation (`docker compose config`) without
  `_docker-compose-validate.yml@v1`;
- local Trivy/gitleaks/SBOM/dependency audit without `_security-gate.yml`,
  `_trivy-scan.yml`, `_sast-gate.yml`, `_dependency-policy.yml` or
  `_supply-chain-evidence.yml` at `@v1`;
- local Python uv/pytest/coverage runner without `_python-uv-test.yml@v1`;
- local ShellCheck/actionlint/Ruff/mypy without `_static-lint.yml@v1`;
- local quality gate without `_quality-gate.yml@v1` or
  `_quality-gate-pr.yml@v1`;
- permanent `skip: true` on mandatory canonical validation;
- direct execution of `optimizr-actions/scripts/**` from a checkout instead
  of calling reusables (loses reusable outputs and evidence);
- canonical reusables that support self-hosted runners called only from
  hosted jobs in a repository that already runs self-hosted jobs, using the
  runner matrix published in `catalog/capabilities.json`.

A local implementation is treated as an avoidable reimplementation only when
the canonical reusable exists and is not called by the repository. A
product-specific extension is legitimate; consumers declare it in their
`docs/adoption.md` with a reason, and the auditor does not parse or guess it.

The Dependabot file itself is optional to GitHub security updates, but Optimizr-managed repositories use it as a source-controlled adoption marker and to declare supported package ecosystems. Repository security settings that the contents API cannot prove remain manual organization controls and are not guessed by the auditor.

The artifact created in the public repository replaces private repository names with deterministic aliases and stores no source snippets, secret names, environment values, hosts or deployment paths. The private issue job runs only after the public job succeeds, including successful upload of the redacted artifact; it then reruns the audit and updates a marker-delimited report in a private repository using `ORG_AUDIT_ISSUE_REF` and a separately scoped issue token. The private report includes the current GitHub Actions run link so the issue is traceable to the run and its sanitized artifact. Both jobs validate their configuration before making API calls; a missing value fails the workflow and is never reported as a successful or skipped audit.

The automatic `schedule` trigger is temporarily removed because issue #167 records that the audit configuration was empty at runtime. `workflow_dispatch` remains available, and both jobs run only when the selected ref is `refs/heads/main` on `[self-hosted, Linux, local-docker]`. Dispatching another ref skips both jobs before their secrets are exposed to job steps. No GitHub-hosted runner is used.

The schedule remains paused until an owner confirms all four GitHub Actions secrets are present and available to this workflow, and InfraOps confirms that `org-adoption-audit.yml@refs/heads/main` is authorized in runner group 8. The owner can then restore the cron trigger in a reviewed change. The manual workflow remains fail-closed and requires complete configuration to finish both report jobs.

The human merge decision is due by **28 December 2026, 07:17 BRT**. Merge this pause only if the secrets or runner authorization are still missing then. Opening a draft does not change `main`; the current schedule remains active until merge, so the scheduled run may occur if the merge happens after its 07:17 BRT time.

### Secrets and permissions

- `ORG_AUDIT_REPOSITORIES`: comma- or newline-separated list of 1–100 unique `owner/name` entries. Each owner and repository segment accepts letters, digits, `.`, `_`, and `-`, up to 100 characters. Example: `example-org/repo-one,example-org/repo-two`.
- `ORG_AUDIT_TOKEN`: fine-grained token limited to the allowlisted repositories, with **Metadata: read-only** and **Contents: read-only**. The audit reads repository metadata and workflow/config files through the Contents API.
- `ORG_AUDIT_ISSUE_REF`: exact `owner/name#number` format with no spaces; owner and name use letters, digits, `.`, `_`, or `-`, and number is a positive decimal integer without a leading zero. Example: `example-org/audit-hub#42`.
- `ORG_AUDIT_ISSUE_TOKEN`: separate fine-grained token limited to the one private issue repository, with **Metadata: read-only** and **Issues: read and write**. GitHub grants this permission at repository scope; it cannot restrict the token to one issue. The script uses `ORG_AUDIT_ISSUE_REF` to select and update only that configured issue, but the token itself can read and write issues throughout its selected repository. An owner who needs a narrower repository boundary can consider a dedicated private repository containing the report issue, subject to owner approval.

Owner setup:

1. In the workflow repository, open **Settings → Secrets and variables → Actions** and create the four repository secrets above. Organization secrets must be restricted to this workflow repository.
2. Store the comma/newline allowlist and the private issue reference using the formats above. Keep both values secret.
3. Create separate fine-grained tokens with the minimum permissions above; do not reuse deploy registry credentials.
4. Ask InfraOps to authorize `org-adoption-audit.yml@refs/heads/main` in runner group 8. Do not change runner group membership in this repository change.
5. Keep the schedule paused until the owner confirms all four secrets are available to the workflow and InfraOps confirms the runner authorization.

Values present only in the runner host environment are not consumed by the current workflow because each job explicitly maps these names from `secrets.*`.

All four values are required for a complete manual run. The public report job needs the allowlist and read token; the private issue job additionally needs the issue reference and its separate issue token. This code change does not configure secrets or validate their live availability. Never print secret values in logs; rotate tokens without changing the formats above.

The workflow rejects blank or whitespace-only configuration before making API calls. The combined CLI independently rejects an empty normalized repository list, blank tokens, and a missing issue reference/token when an issue update was requested. It also fails if either public report file is absent or empty, if the upload action finds no files, or if the uploaded artifact ID or digest is missing. The private issue job is gated on the public job succeeding, so any of those failures prevents the issue update.

The central private issue reference remains owner-provided and is not verified in this public repository. Do not infer it from test fixtures or publish it here. After an owner-authorized `workflow_dispatch` on `main`, operational recovery requires a downloadable sanitized public artifact and a corresponding run link in the configured private issue. A local test or configured secret alone is not operational recovery evidence.

The auditor never edits consumer repositories, enables Dependabot settings, creates pull requests, merges changes or receives production secrets.
