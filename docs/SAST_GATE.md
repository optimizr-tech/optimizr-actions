# Controlled reusable SAST profiles

The SAST gate runs Semgrep 1.170.0 with rules committed to this repository.
Consumers select an allowlisted profile, `python`, `typescript` or `all`.
Remote rule URLs and arbitrary rule inputs are not accepted. The security
suite also invokes this gate for its Python, Node and monorepo profiles.

## Isolated pull request validation

Use a dedicated, disposable Linux runner with the labels below. The runner
must actually be ephemeral, have no production access or secrets, and be
restricted to the intended repositories. A label alone does not provide
isolation. This example intentionally has no GitHub-hosted fallback.

```yaml
name: Source security
on:
  pull_request:
permissions:
  contents: read
jobs:
  sast:
    uses: optimizr-tech/optimizr-actions/.github/workflows/_sast-gate.yml@v1
    with:
      profile: all
      runner_json: '["self-hosted","Linux","ephemeral","security"]'
      self_hosted_mode: ephemeral-pr
```

For trusted main scans, use a separate push workflow on `main` with
`self_hosted_mode: trusted-main` and an authorized isolated Linux runner.
Never run pull request code on persistent or production runners. Configure
runner groups and permissions before enabling the workflow. The gate rejects
incompatible event and mode combinations.

## Decisions and evidence

ERROR and HIGH findings block the gate unless explicitly baselined. CRITICAL
findings always block. Other severities are informational. Scanner errors,
invalid reports and paths outside the
repository fail closed. Raw scanner output stays in a temporary directory;
published finding reports in JSON and SARIF contain only rule IDs, relative paths, positions,
categories, severities and fingerprints. Evidence is bound to the checked SHA.

When Semgrep exits with code 0 but its JSON contains a nonempty `errors`
array, the gate writes `scan-failure.json` instead of normal scan reports.
The gate exits with code 2 and the bundle result remains `failed`. The
diagnostic contains only `status` (`incomplete`), `error_count`, counts by
allowlisted error type in `types` (unknown types become `Other`), and `paths`.
The latter lists up to 100 distinct, sorted, validated repository-relative
paths to existing files. Unsafe paths are omitted. Raw messages, snippets,
source locations and findings are excluded. This additional diagnostic
requires no permission changes or consumer migration.

A legacy finding may be baselined by exact rule ID, path and fingerprint with
an owner, statement and ISO expiry. Expired or malformed baselines fail
closed. Review baseline changes as security-sensitive changes. Keep the
baseline under the repository's review controls.

Rule tuning belongs in this repository and follows the reviewed `@v1` release
process. Roll back by pinning the preceding Actions commit while retaining
an equivalent source-level scan. Do not replace the gate with a global
warning-only mode.

The JSON and SARIF artifacts contain a reduced set of fields. Consumers that
parse raw Semgrep output should migrate to `evidence.json` or the documented
sanitized fields. Review those consumers and existing baseline fingerprints
before publishing this change under `v1`.
