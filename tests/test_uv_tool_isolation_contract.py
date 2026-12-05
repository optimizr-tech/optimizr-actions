"""uv tool install must isolate UV_TOOL_DIR and UV_TOOL_BIN_DIR under RUNNER_TEMP."""

from __future__ import annotations

from pathlib import Path
import re
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
RUNNER_TEMP_RE = re.compile(r"(?:\$\{?RUNNER_TEMP\}?|\$\{\{\s*runner\.temp\s*\}\})")


def _iter_yaml_steps(path: Path) -> list[tuple[str, dict]]:
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        return []
    result: list[tuple[str, dict]] = []
    if "runs" in doc and isinstance(doc["runs"], dict):
        for step in doc["runs"].get("steps", []) or []:
            if isinstance(step, dict):
                result.append((step.get("name", "<unnamed>"), step))
    for job_name, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps", []) or []:
            if isinstance(step, dict):
                result.append((f"{job_name}/{step.get('name', '<unnamed>')}", step))
    return result


def _env_or_run_value(step: dict, var_name: str) -> str | None:
    env = step.get("env") or {}
    if isinstance(env, dict) and var_name in env:
        return str(env[var_name])
    run_script = str(step.get("run") or "")
    match = re.search(
        rf'^\s*(?:export\s+)?{re.escape(var_name)}=["\']?([^\s"\']+)',
        run_script,
        re.MULTILINE,
    )
    return match.group(1) if match else None


class UvToolIsolationContractTests(unittest.TestCase):
    def test_every_uv_tool_install_isolates_tool_and_bin_dirs_under_runner_temp(self) -> None:
        files = sorted((ROOT / ".github/actions").glob("*/action.yml")) + sorted(
            (ROOT / ".github/workflows").glob("*.yml")
        )
        seen = 0
        for path in files:
            for step_label, step in _iter_yaml_steps(path):
                run_script = str(step.get("run") or "")
                if "uv tool install" not in run_script:
                    continue
                seen += 1
                rel = path.relative_to(ROOT).as_posix()
                with self.subTest(file=rel, step=step_label):
                    tool_dir = _env_or_run_value(step, "UV_TOOL_DIR")
                    bin_dir = _env_or_run_value(step, "UV_TOOL_BIN_DIR")
                    self.assertIsNotNone(tool_dir, "UV_TOOL_DIR must be set")
                    self.assertIsNotNone(bin_dir, "UV_TOOL_BIN_DIR must be set")
                    self.assertRegex(tool_dir, RUNNER_TEMP_RE)
                    self.assertRegex(bin_dir, RUNNER_TEMP_RE)
                    self.assertNotIn("$HOME/.local/bin", run_script)

        self.assertGreaterEqual(seen, 2)

    def test_sast_gate_invokes_isolated_semgrep_without_home_local_bin(self) -> None:
        text = (ROOT / ".github/actions/sast-gate/action.yml").read_text(encoding="utf-8")
        self.assertNotIn("$HOME/.local/bin", text)
        self.assertIn('UV_TOOL_DIR="$RUNNER_TEMP/uv-tools"', text)
        self.assertIn('UV_TOOL_BIN_DIR="$RUNNER_TEMP/uv-bin"', text)
        self.assertIn('$UV_TOOL_BIN_DIR/semgrep', text)

    def test_dependency_policy_poetry_uses_isolated_uv_bin_dir(self) -> None:
        text = (ROOT / ".github/actions/dependency-policy/action.yml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("$HOME/.local/bin", text)
        poetry_case = text.split("python-poetry)", 1)[1].split("node-pnpm)", 1)[0]
        self.assertIn('UV_TOOL_DIR="$RUNNER_TEMP/uv-tools"', poetry_case)
        self.assertIn('UV_TOOL_BIN_DIR="$RUNNER_TEMP/uv-bin"', poetry_case)
        self.assertIn('PATH="$UV_TOOL_BIN_DIR:$PATH"', poetry_case)


if __name__ == "__main__":
    unittest.main()
