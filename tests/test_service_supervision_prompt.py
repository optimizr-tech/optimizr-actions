from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ServiceSupervisionPromptTests(unittest.TestCase):
    def test_readme_links_to_prompt(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("docs/SERVICE_SUPERVISION_PROMPT.md", readme)

    def test_prompt_preserves_supervision_contract(self):
        prompt = (ROOT / "docs/SERVICE_SUPERVISION_PROMPT.md").read_text(encoding="utf-8")
        for requirement in (
            "Dependabot",
            "24 hours",
            "run, job, step, SHA",
            "regression test",
            "validate.py",
            "72 characters",
            "current head SHA",
            "15 minutes",
            "production runners",
            "warnings",
            "technical debt",
            "acceptance criterion",
        ):
            with self.subTest(requirement=requirement):
                self.assertIn(requirement, prompt)
