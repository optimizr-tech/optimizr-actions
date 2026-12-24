from __future__ import annotations

import argparse
from contextlib import nullcontext
import ipaddress
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from public_proxy import PublicEgressProxy

LHCI_VERSION = "0.16.1"
CHROME_VERSION = "159.0.8154.112"
CHROME_URL = (
    "https://storage.googleapis.com/chrome-for-testing-public/"
    f"{CHROME_VERSION}/linux64/chrome-linux64.zip"
)
DEFAULT_BLOCKED_URL_PATTERNS = (
    "*google-analytics.com/*",
    "*googletagmanager.com/*",
    "*googletagservices.com/*",
    "*connect.facebook.net/*",
    "*facebook.net/*",
    "*segment.io/*",
    "*api.segment.io/*",
    "*mixpanel.com/*",
    "*matomo/*",
)
COLLECTION_RUNS = 3
ALLOWED_SURFACES = {"storefront", "institutional", "serve-admin", "corp-docs"}
ADMIN_SURFACES = {"serve-admin", "corp-docs"}
SEO_SURFACES = {"storefront", "institutional"}
ID_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")


def _resolve_addresses(host: str) -> set[str]:
    try:
        return {item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except OSError as exc:
        raise ValueError("public target host did not resolve") from exc


def _safe_script_path(value: Any, repo_root: Path) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("local synthetic targets require start and stop script paths")
    candidate = Path(value)
    if candidate.is_absolute() or ".." in candidate.parts or not candidate.parts:
        raise ValueError("local script paths must stay inside the caller checkout")
    root = repo_root.resolve()
    resolved = (root / candidate).resolve(strict=True)
    if not resolved.is_file() or not resolved.is_relative_to(root):
        raise ValueError("local script path must name a file inside the caller checkout")
    return candidate.as_posix()


def _validate_target(target: Any, repo_root: Path) -> dict[str, Any]:
    if not isinstance(target, dict) or set(target) != {"id", "surface", "mode", "url"}:
        raise ValueError("each target must contain only id, surface, mode, and url")
    target_id = target["id"]
    surface = target["surface"]
    mode = target["mode"]
    url = target["url"]
    if not isinstance(target_id, str) or not ID_PATTERN.fullmatch(target_id):
        raise ValueError("target id must be a lowercase identifier")
    if surface not in ALLOWED_SURFACES:
        raise ValueError("target surface is not supported")
    if mode not in {"read-only-public", "local-synthetic"}:
        raise ValueError("target mode must be read-only-public or local-synthetic")
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError("target URL is invalid")
    parsed = urlsplit(url)
    if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("target URL must not contain credentials, query, or fragment")
    if surface in ADMIN_SURFACES and mode != "local-synthetic":
        raise ValueError("admin login targets must use a local synthetic build")
    if mode == "local-synthetic":
        if surface not in ADMIN_SURFACES:
            raise ValueError("local synthetic mode is reserved for internal login screens")
        if parsed.scheme != "http" or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError("local synthetic targets must use a loopback HTTP URL")
    else:
        if parsed.scheme != "https" or (parsed.port is not None and parsed.port != 443):
            raise ValueError("public read-only targets must use HTTPS on the standard port")
        try:
            literal = ipaddress.ip_address(parsed.hostname)
            addresses = {str(literal)}
        except ValueError:
            addresses = _resolve_addresses(parsed.hostname)
        if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
            raise ValueError("public target host must resolve only to public addresses")
    return {"id": target_id, "surface": surface, "mode": mode, "url": url, "seo": surface in SEO_SURFACES}


def parse_manifest(manifest: Any, repo_root: Path) -> tuple[list[dict[str, Any]], str | None, str | None]:
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    allowed = {"targets", "blocked_url_patterns", "local_start_script", "local_stop_script"}
    if set(manifest) - allowed:
        raise ValueError("manifest contains unsupported fields")
    targets_raw = manifest.get("targets")
    if not isinstance(targets_raw, list) or not 1 <= len(targets_raw) <= 8:
        raise ValueError("manifest must contain between one and eight targets")
    targets = [_validate_target(target, repo_root) for target in targets_raw]
    ids = [target["id"] for target in targets]
    urls = [target["url"] for target in targets]
    if len(ids) != len(set(ids)) or len(urls) != len(set(urls)):
        raise ValueError("target ids and URLs must be unique")

    blocked = manifest.get("blocked_url_patterns", [])
    if not isinstance(blocked, list) or len(blocked) > 50:
        raise ValueError("blocked_url_patterns must be an array with at most 50 entries")
    for pattern in blocked:
        if (
            not isinstance(pattern, str)
            or not pattern
            or len(pattern) > 256
            or not pattern.isprintable()
            or any(character.isspace() for character in pattern)
        ):
            raise ValueError("blocked URL patterns must be short printable patterns without spaces")

    has_local = any(target["mode"] == "local-synthetic" for target in targets)
    start_value = manifest.get("local_start_script")
    stop_value = manifest.get("local_stop_script")
    if has_local:
        start_script = _safe_script_path(start_value, repo_root)
        stop_script = _safe_script_path(stop_value, repo_root)
    else:
        if start_value is not None or stop_value is not None:
            raise ValueError("local start/stop scripts are only allowed for local synthetic targets")
        start_script = None
        stop_script = None
    return targets, start_script, stop_script


def _repository_is_private(repository: str, token: str) -> bool:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("GitHub repository identity is invalid")
    request = urllib.request.Request(
        f"https://api.github.com/repos/{repository}",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            data = json.load(response)
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        raise ValueError("could not verify repository visibility; refusing to publish reports") from exc
    return data.get("private") is True


def _write_output(name: str, value: str) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    with Path(output_path).open("a", encoding="utf-8") as output:
        output.write(f"{name}={value}\n")


def validate_command(args: argparse.Namespace) -> None:
    repo_root = Path(args.repo_root).resolve(strict=True)
    manifest_path = Path(args.manifest)
    if manifest_path.is_absolute() or ".." in manifest_path.parts:
        raise ValueError("manifest path must stay inside the caller checkout")
    manifest_file = (repo_root / manifest_path).resolve(strict=True)
    if not manifest_file.is_file() or not manifest_file.is_relative_to(repo_root):
        raise ValueError("manifest path must name a file inside the caller checkout")
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    targets, start_script, stop_script = parse_manifest(manifest, repo_root)

    repository = os.environ.get("GITHUB_REPOSITORY", "")
    token = os.environ.get("GITHUB_TOKEN", "")
    if not repository or not token or not _repository_is_private(repository, token):
        raise ValueError("Lighthouse report artifacts require a private consumer repository")

    output_dir = Path(args.output_dir).resolve()
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    output_dir.write_text(
        json.dumps(
            {
                "targets": targets,
                "blocked_url_patterns": manifest.get("blocked_url_patterns", []),
                "local_start_script": start_script,
                "local_stop_script": stop_script,
            },
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )
    _write_output("valid", "true")
    _write_output("has_local", str(any(target["mode"] == "local-synthetic" for target in targets)).lower())
    _write_output("manifest_file", str(output_dir))
    _write_output("local_start_script", start_script or "")
    _write_output("local_stop_script", stop_script or "")
    print(f"Validated {len(targets)} target entries without logging URLs.")


def download_chrome(destination: Path) -> Path:
    destination.mkdir(parents=True, exist_ok=True)
    archive = destination / "chrome-linux64.zip"
    chrome_dir = destination / "chrome-linux64"
    request = urllib.request.Request(CHROME_URL, headers={"User-Agent": "optimizr-lighthouse-measurement"})
    try:
        with urllib.request.urlopen(request, timeout=90) as response, archive.open("wb") as output:
            shutil.copyfileobj(response, output)
    except (OSError, urllib.error.URLError) as exc:
        archive.unlink(missing_ok=True)
        raise RuntimeError("could not download the pinned Chrome for Testing archive") from exc
    try:
        with zipfile.ZipFile(archive) as zipped:
            for member in zipped.infolist():
                target = (destination / member.filename).resolve()
                if not target.is_relative_to(destination.resolve()):
                    raise RuntimeError("Chrome archive contains an unsafe path")
            zipped.extractall(destination)
    except (OSError, zipfile.BadZipFile) as exc:
        raise RuntimeError("the pinned Chrome for Testing archive is invalid") from exc
    chrome = chrome_dir / "chrome"
    if not chrome.is_file():
        raise RuntimeError("the pinned Chrome executable is missing")
    chrome.chmod(chrome.stat().st_mode | 0o111)
    version = subprocess.run([str(chrome), "--version"], capture_output=True, text=True, check=False)
    if version.returncode or CHROME_VERSION not in version.stdout:
        raise RuntimeError("Chrome for Testing did not match the pinned version")
    archive.unlink(missing_ok=True)
    return chrome


def _lhr_from_file(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(value, dict):
        return None
    if isinstance(value.get("lhr"), dict):
        value = value["lhr"]
    elif isinstance(value.get("lighthouseResult"), dict):
        value = value["lighthouseResult"]
    return value if isinstance(value.get("audits"), dict) and isinstance(value.get("requestedUrl"), str) else None


def _audit_score(lhr: dict[str, Any], key: str) -> float | None:
    value = lhr.get("categories", {}).get(key, {}).get("score")
    return round(value * 100, 1) if isinstance(value, (int, float)) else None


def _resource_totals(lhr: dict[str, Any]) -> tuple[int | None, int | None, int | None]:
    audits = lhr.get("audits", {})
    request_details = audits.get("network-requests", {}).get("details", {})
    requests = request_details.get("items") if isinstance(request_details, dict) else None
    request_count = len(requests) if isinstance(requests, list) else None
    summary_details = audits.get("resource-summary", {}).get("details", {})
    summaries = summary_details.get("items") if isinstance(summary_details, dict) else None
    if not isinstance(summaries, list):
        return request_count, None, None
    js_bytes = 0
    image_bytes = 0
    saw_script = False
    saw_image = False
    for item in summaries:
        if not isinstance(item, dict):
            continue
        resource_type = item.get("resourceType")
        transfer = item.get("transferSize", item.get("totalBytes"))
        if not isinstance(transfer, (int, float)):
            continue
        if resource_type == "Script":
            js_bytes += int(transfer)
            saw_script = True
        elif resource_type == "Image":
            image_bytes += int(transfer)
            saw_image = True
    return request_count, js_bytes if saw_script else None, image_bytes if saw_image else None


def _median(values: list[float | int | None]) -> float | int | None:
    present = [value for value in values if value is not None]
    return statistics.median(present) if present else None


def _format_metric(value: float | int | None, suffix: str = "") -> str:
    if value is None:
        return "n/a"
    if suffix == " KiB":
        return f"{float(value) / 1024:.1f}{suffix}"
    return f"{value}{suffix}"


def summarize_reports(manifest: dict[str, Any], report_root: Path) -> list[dict[str, Any]]:
    targets = manifest["targets"]
    all_reports: list[dict[str, Any]] = []
    for report_path in report_root.rglob("*.json"):
        lhr = _lhr_from_file(report_path)
        if lhr is not None:
            all_reports.append({"path": report_path, "lhr": lhr})
    rows: list[dict[str, Any]] = []
    for target in targets:
        for device in ("mobile", "desktop"):
            matching = [
                item["lhr"]
                for item in all_reports
                if item["lhr"].get("requestedUrl") == target["url"]
                and f"/{target['mode']}-{device}" in item["path"].as_posix()
            ]
            if len(matching) != COLLECTION_RUNS:
                raise RuntimeError(
                    f"expected {COLLECTION_RUNS} {device} Lighthouse reports for target {target['id']}; "
                    f"got {len(matching)}"
                )
            request_counts: list[int | None] = []
            js_sizes: list[int | None] = []
            image_sizes: list[int | None] = []
            for lhr in matching:
                request_count, js_bytes, image_bytes = _resource_totals(lhr)
                request_counts.append(request_count)
                js_sizes.append(js_bytes)
                image_sizes.append(image_bytes)
            rows.append(
                {
                    "target": target["id"],
                    "surface": target["surface"],
                    "device": device,
                    "accessibility": _median([_audit_score(lhr, "accessibility") for lhr in matching]),
                    "best_practices": _median([_audit_score(lhr, "best-practices") for lhr in matching]),
                    "performance": _median([_audit_score(lhr, "performance") for lhr in matching]),
                    "seo": _median([_audit_score(lhr, "seo") for lhr in matching]) if target["seo"] else None,
                    "requests": _median(request_counts),
                    "javascript_bytes": _median(js_sizes),
                    "image_bytes": _median(image_sizes),
                }
            )
    return rows


def _write_summary(rows: list[dict[str, Any]], output_dir: Path) -> None:
    summary_json = output_dir / "summary.json"
    summary_md = output_dir / "summary.md"
    summary_json.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    lines = [
        "| Target | Device | Accessibility | Best practices | Performance | SEO | Requests | JS | Images |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in rows:
        lines.append(
            "| {target} | {device} | {accessibility} | {best_practices} | {performance} | {seo} | {requests} | {js} | {images} |".format(
                target=row["target"],
                device=row["device"],
                accessibility=_format_metric(row["accessibility"], "%"),
                best_practices=_format_metric(row["best_practices"], "%"),
                performance=_format_metric(row["performance"], "%"),
                seo=_format_metric(row["seo"], "%"),
                requests=_format_metric(row["requests"]),
                js=_format_metric(row["javascript_bytes"], " KiB"),
                images=_format_metric(row["image_bytes"], " KiB"),
            )
        )
    summary_md.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _chrome_flags(mode: str, proxy_address: str | None) -> str:
    launch_args = ["--disable-dev-shm-usage"]
    if mode == "read-only-public":
        if not proxy_address:
            raise ValueError("public measurement requires the local egress proxy")
        launch_args.extend(
            (
                f"--proxy-server={proxy_address}",
                "--proxy-bypass-list=<-loopback>",
                "--disable-quic",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                '--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"',
            )
        )
    elif proxy_address is not None:
        raise ValueError("local synthetic measurement must not use the public egress proxy")
    return " ".join(launch_args)


def _require_unprivileged_chrome() -> None:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise RuntimeError("Lighthouse Chrome must run as an unprivileged user to keep the sandbox enabled")


def _collect_settings(
    device: str,
    categories: list[str],
    mode: str,
    proxy_address: str | None,
    blocked_url_patterns: list[str],
) -> dict[str, Any]:
    settings: dict[str, Any] = {
        "onlyCategories": categories,
        "chromeFlags": _chrome_flags(mode, proxy_address),
        "blockedUrlPatterns": blocked_url_patterns,
    }
    if device == "desktop":
        settings["preset"] = "desktop"
    elif device != "mobile":
        raise ValueError(f"unsupported Lighthouse device: {device}")
    return settings


def collect_command(args: argparse.Namespace) -> None:
    _require_unprivileged_chrome()
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    report_root = Path(args.output_dir).resolve()
    report_root.mkdir(parents=True, exist_ok=True)
    workspace = Path(args.workspace).resolve()
    groups: dict[tuple[str, bool], list[dict[str, Any]]] = {}
    for target in manifest["targets"]:
        groups.setdefault((target["mode"], target["seo"]), []).append(target)
    with tempfile.TemporaryDirectory(prefix="optimizr-lighthouse-config-") as temp:
        temp_root = Path(temp)
        for device in ("mobile", "desktop"):
            for (mode, include_seo), targets in groups.items():
                categories = ["accessibility", "best-practices", "performance"]
                if include_seo:
                    categories.append("seo")
                proxy_context = PublicEgressProxy() if mode == "read-only-public" else nullcontext(None)
                with proxy_context as proxy_address:
                    destination = report_root / f"{mode}-{device}-{'seo' if include_seo else 'no-seo'}"
                    config_path = temp_root / f"{mode}-{device}-{'seo' if include_seo else 'no-seo'}.json"
                    config = {
                        "ci": {
                            "collect": {
                                "url": [target["url"] for target in targets],
                                "numberOfRuns": COLLECTION_RUNS,
                                "chromePath": args.chrome_path,
                                "settings": _collect_settings(
                                    device,
                                    categories,
                                    mode,
                                    proxy_address,
                                    list(DEFAULT_BLOCKED_URL_PATTERNS)
                                    + list(manifest["blocked_url_patterns"]),
                                ),
                            },
                            "upload": {"target": "filesystem", "outputDir": str(destination)},
                        }
                    }
                    config_path.write_text(json.dumps(config), encoding="utf-8")
                    result = subprocess.run(
                        [args.lhci_bin, "autorun", f"--config={config_path}"],
                        cwd=workspace,
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=600,
                        env={**os.environ, "CHROME_PATH": args.chrome_path},
                    )
                    if mode == "read-only-public" and proxy_context.connect_requests == 0:
                        raise RuntimeError(
                            "Lighthouse did not contact the required local egress proxy; refusing the report"
                        )
                    if result.returncode:
                        raise RuntimeError(
                            f"Lighthouse collection failed for {mode} {device} group with exit {result.returncode}"
                        )
    rows = summarize_reports(manifest, report_root)
    _write_summary(rows, report_root)
    summary = (report_root / "summary.md").read_text(encoding="utf-8")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with Path(summary_path).open("a", encoding="utf-8") as output:
            output.write("## Lighthouse measurement medians\n\n")
            output.write(summary)
            output.write("\n")
    print(f"Recorded {COLLECTION_RUNS} mobile and desktop runs for {len(manifest['targets'])} target pages.")


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Prepare and run a private Lighthouse measurement.")
    commands = result.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate")
    validate.add_argument("--repo-root", required=True)
    validate.add_argument("--manifest", required=True)
    validate.add_argument("--output-dir", required=True)
    collect = commands.add_parser("collect")
    collect.add_argument("--manifest", required=True)
    collect.add_argument("--output-dir", required=True)
    collect.add_argument("--workspace", required=True)
    collect.add_argument("--lhci-bin", required=True)
    collect.add_argument("--chrome-path", required=True)
    chrome = commands.add_parser("download-chrome")
    chrome.add_argument("--destination", required=True)
    return result


def main() -> int:
    args = parser().parse_args()
    try:
        if args.command == "validate":
            validate_command(args)
        elif args.command == "collect":
            collect_command(args)
        else:
            chrome = download_chrome(Path(args.destination))
            print(chrome)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        # Do not echo target URLs, manifest contents, API response bodies, or subprocess logs.
        print(f"Lighthouse measurement blocked: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
