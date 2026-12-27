#!/usr/bin/env python3
"""Run controlled local Semgrep profiles with expiring exact baselines."""

from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import re
import tempfile
from urllib.parse import quote
from typing import Any, Iterable, Sequence

PROFILES = {
    "python": ["python.yml"],
    "typescript": ["typescript.yml"],
    "all": ["python.yml", "typescript.yml"],
}


class SastError(ValueError):
    """Raised when a SAST profile, baseline, or report is invalid."""


def profile_configs(profile: str) -> list[str]:
    if profile not in PROFILES:
        raise SastError(f"profile must be one of: {', '.join(PROFILES)}")
    return list(PROFILES[profile])


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SastError(f"invalid JSON file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise SastError(f"JSON root must be an object: {path}")
    return data


def load_baseline(path: Path | None, today: str | None = None) -> set[tuple[str, str, str]]:
    if path is None:
        return set()
    data = _read_json(path)
    if data.get("version") != 1 or not isinstance(data.get("findings"), list):
        raise SastError("baseline must use version 1 and contain a findings array")
    current = date.fromisoformat(today) if today else datetime.now(timezone.utc).date()
    result: set[tuple[str, str, str]] = set()
    for entry in data["findings"]:
        if not isinstance(entry, dict):
            raise SastError("baseline findings must be objects")
        required = ("rule_id", "path", "fingerprint", "owner", "statement", "expires")
        if any(not isinstance(entry.get(key), str) or not entry[key].strip() for key in required):
            raise SastError("baseline findings require rule_id, path, fingerprint, owner, statement and expires")
        if Path(entry["path"]).is_absolute() or ".." in Path(entry["path"]).parts:
            raise SastError("baseline paths must be repository relative")
        if date.fromisoformat(entry["expires"]) < current:
            raise SastError(f"expired SAST baseline: {entry['rule_id']} {entry['path']}")
        result.add((entry["rule_id"], entry["path"], entry["fingerprint"]))
    return result


def _fingerprint(finding: dict[str, Any]) -> str:
    extra = finding.get("extra") if isinstance(finding.get("extra"), dict) else {}
    supplied = extra.get("fingerprint")
    if isinstance(supplied, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", supplied):
        return supplied
    start = finding.get("start") if isinstance(finding.get("start"), dict) else {}
    raw = "|".join([
        str(finding.get("check_id", "")),
        str(finding.get("path", "")),
        str(start.get("line", "")),
        str(start.get("col", "")),
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _sanitize(finding: dict[str, Any]) -> dict[str, str]:
    extra = finding.get("extra") if isinstance(finding.get("extra"), dict) else {}
    metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
    return {
        "rule_id": str(finding.get("check_id", "")),
        "path": str(finding.get("path", "")),
        "fingerprint": _fingerprint(finding),
        "severity": str(extra.get("severity", "WARNING")).upper(),
        "category": str(metadata.get("category", "security")),
    }


def filter_findings(findings: Iterable[dict[str, Any]], baseline: set[tuple[str, str, str]], *, blocking_severities: set[str]) -> dict[str, list[dict[str, str]]]:
    blocking: list[dict[str, str]] = []
    suppressed: list[dict[str, str]] = []
    informational: list[dict[str, str]] = []
    for raw in findings:
        item = _sanitize(raw)
        key = (item["rule_id"], item["path"], item["fingerprint"])
        if item["severity"] == "CRITICAL" and "CRITICAL" in blocking_severities:
            blocking.append(item)
        elif key in baseline:
            suppressed.append(item)
        elif item["severity"] in blocking_severities:
            blocking.append(item)
        else:
            informational.append(item)
    return {"blocking": blocking, "suppressed": suppressed, "informational": informational}


def sanitize_semgrep_json(report: dict[str, Any], *, root: Path | None = None) -> dict[str, Any]:
    """Publish only the fields needed for decisions and locating findings."""
    findings = report.get("results")
    errors = report.get("errors", [])
    if not isinstance(findings, list) or not isinstance(errors, list) or errors:
        raise SastError("Semgrep reported an incomplete or invalid scan")
    results = []
    for finding in findings:
        if not isinstance(finding, dict):
            raise SastError("invalid Semgrep finding")
        rule = finding.get("check_id")
        path = finding.get("path")
        extra = finding.get("extra")
        if not isinstance(rule, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", rule):
            raise SastError("invalid Semgrep rule ID")
        if not isinstance(path, str) or not path or not isinstance(extra, dict):
            raise SastError("invalid Semgrep finding location")
        if root is not None:
            candidate = Path(path)
            if not candidate.is_absolute():
                candidate = root / candidate
            try:
                path = candidate.resolve().relative_to(root.resolve()).as_posix()
            except ValueError as exc:
                raise SastError("Semgrep finding escapes the repository") from exc
        severity = str(extra.get("severity", "")).upper()
        if severity not in {"ERROR", "WARNING", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise SastError("invalid Semgrep finding severity")
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        category = metadata.get("category", "security")
        if not isinstance(category, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", category):
            category = "security"
        item = {"check_id": rule, "path": path, "extra": {
            "severity": severity, "metadata": {"category": category},
        }}
        for position in ("start", "end"):
            value = finding.get(position)
            if isinstance(value, dict):
                item[position] = {
                    key: value[key] for key in ("line", "col")
                    if type(value.get(key)) is int and value[key] > 0
                }
        supplied = extra.get("fingerprint")
        if not isinstance(supplied, str) or not re.fullmatch(r"[0-9a-fA-F]{32,128}", supplied):
            supplied = None
        item["extra"]["fingerprint"] = _fingerprint({
            **item, "extra": {"fingerprint": supplied},
        })
        results.append(item)
    return {"results": results, "errors": []}


def report_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Build source-free SARIF from the same findings used for the gate."""
    results = []
    for finding in report["results"]:
        severity = finding["extra"]["severity"]
        location: dict[str, Any] = {"artifactLocation": {"uri": quote(finding["path"], safe="/")}}
        line = finding.get("start", {}).get("line")
        if line:
            location["region"] = {"startLine": line}
        results.append({
            "ruleId": finding["check_id"],
            "level": "error" if severity in {"ERROR", "HIGH", "CRITICAL"} else "warning",
            "message": {"text": finding["check_id"]},
            "locations": [{"physicalLocation": location}],
            "partialFingerprints": {"optimizr": finding["extra"]["fingerprint"]},
        })
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep"}}, "results": results}]}


def sanitize_sarif(report: dict[str, Any]) -> dict[str, Any]:
    def clean(value: Any) -> Any:
        if isinstance(value, list):
            return [clean(item) for item in value]
        if isinstance(value, dict):
            result = {}
            for key, item in value.items():
                if key in {"snippet", "contextRegion", "artifactContent", "fixes", "replacement", "insertedContent"}:
                    continue
                result[key] = clean(item)
            return result
        return value
    cleaned = clean(report)
    if not isinstance(cleaned, dict):
        raise SastError("sanitized SARIF root must remain an object")
    return cleaned


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_scan_failure(errors: list[Any], root: Path, evidence_dir: Path) -> None:
    counts: dict[str, int] = {}
    paths: set[str] = set()
    root = root.resolve()
    for error in errors:
        item = error if isinstance(error, dict) else {}
        kind = item.get("type")
        # Semgrep encodes PartialParsing as [tag, raw source locations].
        if isinstance(kind, list) and kind:
            kind = kind[0]
        if kind not in ("PartialParsing", "SyntaxError", "ParseError", "Timeout", "OutOfMemory"):
            kind = "Other"
        counts[kind] = counts.get(kind, 0) + 1
        path = item.get("path")
        if not isinstance(path, str) or ".." in Path(path).parts:
            continue
        try:
            candidate = root / path
            relative = candidate.relative_to(root).as_posix()
            if (re.fullmatch(r"[A-Za-z0-9_@./-]{1,240}", relative)
                    and candidate.resolve(strict=True) == candidate and candidate.is_file()):
                paths.add(relative)
        except (OSError, RuntimeError, ValueError):
            continue
    payload = {"status": "incomplete", "error_count": len(errors),
               "types": counts, "paths": sorted(paths)[:100]}
    evidence_dir.mkdir(parents=True, exist_ok=True)
    with (evidence_dir / "scan-failure.json").open("x", encoding="utf-8") as output:
        json.dump(payload, output, indent=2, sort_keys=True)
        output.write("\n")


def run_semgrep(
    *, root: Path, rules_dir: Path, profile: str, baseline_path: Path | None,
    evidence_dir: Path, semgrep: str, semgrep_version: str, repository: str, head_sha: str,
) -> int:
    if not repository or len(repository) > 200 or "\n" in repository:
        raise SastError("repository must be a bounded non-empty identifier")
    if not re.fullmatch(r"[0-9a-f]{40}", head_sha):
        raise SastError("head_sha must be a lowercase 40-character commit SHA")
    configs = [rules_dir / name for name in profile_configs(profile)]
    for config in configs:
        if not config.is_file() or not config.resolve().is_relative_to(rules_dir.resolve()):
            raise SastError(f"missing local rule profile: {config}")
    common = [semgrep, "scan", "--jobs=1", "--metrics=off", "--disable-version-check", "--no-rewrite-rule-ids"]
    config_args: list[str] = []
    for config in configs:
        config_args.extend(["--config", str(config)])
    # Raw scanner output can contain source and secrets. Never place it in
    # the artifact directory, including when the scanner fails.
    with tempfile.TemporaryDirectory(prefix="optimizr-sast-") as temporary:
        raw = Path(temporary) / "semgrep.json"
        scan = subprocess.run(
            [*common, *config_args, "--json", "--output", str(raw), str(root)],
            cwd=root, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if scan.returncode != 0:
            raise SastError(f"Semgrep scan failed with exit code {scan.returncode}")
        data = _read_json(raw)
        errors = data.get("errors")
        if isinstance(errors, list) and errors:
            _write_scan_failure(errors, root, evidence_dir)
        report = sanitize_semgrep_json(data, root=root)
    baseline = load_baseline(baseline_path)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    json_report = evidence_dir / "semgrep.json"
    sarif_report = evidence_dir / "semgrep.sarif"
    json_report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    sarif = report_sarif(report)
    sarif_report.write_text(json.dumps(sarif, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    decision = filter_findings(report["results"], baseline, blocking_severities={"ERROR", "HIGH", "CRITICAL"})
    payload = {
        "schema_version": 1,
        "repository": repository,
        "head_sha": head_sha,
        "profile": profile,
        "rules": {path.name: _sha256(path) for path in configs},
        "semgrep_version": semgrep_version,
        "reports": {"json_sha256": _sha256(json_report), "sarif_sha256": _sha256(sarif_report)},
        "decision": decision,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    (evidence_dir / "evidence.json").write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0 if not decision["blocking"] else 1


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--rules-dir", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--baseline", default="")
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--semgrep", default="semgrep")
    parser.add_argument("--semgrep-version", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--head-sha", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        baseline = Path(args.baseline) if args.baseline else None
        return run_semgrep(
            root=Path(args.root).resolve(), rules_dir=Path(args.rules_dir).resolve(), profile=args.profile,
            baseline_path=baseline, evidence_dir=Path(args.evidence_dir), semgrep=args.semgrep,
            semgrep_version=args.semgrep_version, repository=args.repository, head_sha=args.head_sha,
        )
    except (SastError, OSError, subprocess.CalledProcessError) as exc:
        print(f"SAST gate error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
