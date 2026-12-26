# Lighthouse measurements

## Scope

The reusable `_lighthouse.yml` workflow measures pages only. It does not gate pull requests or deployments. Consumer workflows may call it from `schedule` and `workflow_dispatch`; the reusable job accepts only the consumer's protected `main` ref. Measurements run serially on `[self-hosted, Linux, local-docker]` and stop after 15 minutes.

Phase one covers the storefront home, product and empty-cart pages; the institutional home; and the Serve Admin and Corp Docs login pages. Admin and Corp Docs targets must use local synthetic builds. Do not provide production credentials. The job submits no forms, orders, registrations, payments or other writes.

Each page receives three mobile and three desktop Lighthouse runs. The report records medians for accessibility, best practices, performance and, for storefront and institutional pages only, SEO. It also records JavaScript bytes, image bytes and request count. Phase one sets no score thresholds. After seven days of measurements, propose page-specific limits from the observed medians for owner approval.

## Target manifest

Keep the manifest in the consumer repository. It can contain up to eight unique targets. Each entry has a non-sensitive identifier, one allowed surface, one mode, and a URL. Public targets use HTTPS on the standard port with no credentials, query or fragment. Admin login targets use a local synthetic HTTP build only. When local targets exist, the manifest names repository-relative start and stop scripts; both must be regular files inside the caller checkout.

The runner rechecks every destination at connection time through a local loopback proxy. The proxy resolves each `CONNECT` host once, rejects the entire answer if any returned address is not public, and connects directly to one checked numeric address. Chrome is configured to use that proxy for all requests, to route loopback URLs through it, to disable browser-side DNS resolution for page hosts, to disable QUIC, and to prevent WebRTC from using non-proxied UDP. The proxy permits only HTTPS on port 443. A redirect or page resource receives the same checks as the initial page. If the proxy fails, Chrome has no `DIRECT` fallback.

The runner passes these flags through LHCI 0.16.1 `collect.settings.chromeFlags`; it does not use a Puppeteer script. The integrated verification command `python scripts/lighthouse/verify_real_lhci_proxy.py` runs the real LHCI CLI and Chrome against a synthetic HTTPS fixture. It requires the Python `cryptography` package to create an ephemeral certificate in a temporary directory. It checks that both a redirect and a page resource targeting loopback reach the proxy and are rejected before the synthetic origin receives them. The job rejects UID 0 and leaves Chrome's sandbox enabled; it does not use `--no-sandbox`.

Known analytics and visit-counting endpoints are blocked so measurement traffic does not pollute analytics. Do not put credentials, internal addresses or store data in the public `optimizr-actions` repository, its workflow source or logs.

## Report storage and privacy

The workflow rejects any public repository as a consumer because GitHub Actions artifacts can be downloaded by repository readers. Reports are uploaded only as private workflow artifacts and retained for 14 days. `temporary-public-storage` is prohibited. The action never uploads Lighthouse data to a third-party service. The public reusable-workflow repository stores the implementation and contract tests only; consumers supply their own private manifest and target pages.

The step summary contains target identifiers and aggregate measurements, not URLs, customer data or raw page content. Full Lighthouse reports remain in the private artifact. Access to these reports follows the consumer repository's read permissions.

## Failure behavior

Validation fails closed for public targets that resolve to a private, loopback, link-local, reserved or otherwise non-global address. The proxy rejects plain HTTP, non-443 CONNECT requests, and unresolved destinations. Local synthetic targets are isolated from public measurements and must not use production data. Any failed Lighthouse collection fails the workflow; there is no threshold-based deployment effect.

## Adoption

Service repositories should call the reusable workflow by `@v1` only after the owner approves publication of that tag. Third-party actions remain pinned to immutable SHAs. Each consumer adds its own scheduled and manual caller workflow on `main`, with exact target IDs and its local synthetic start/stop scripts where applicable. Do not run against production workflows that create, update, authenticate, or pay.
