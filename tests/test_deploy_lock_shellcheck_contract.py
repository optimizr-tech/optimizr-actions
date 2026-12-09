from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
DEPLOY_WORKFLOWS = (
    ROOT / ".github/workflows/_vps-monorepo-deploy.yml",
    ROOT / ".github/workflows/_vps-self-hosted-deploy.yml",
)


class DeployLockShellcheckContractTests(unittest.TestCase):
    def test_inner_bash_parameter_expansion_has_scoped_suppression(self) -> None:
        lock_holder = re.compile(
            r"(?m)^[ \t]*# shellcheck disable=SC2016\b[^\r\n]*\r?\n"
            r"[ \t]*\"\$\{launcher\[@\]\}\" flock -s -w \"\$LOCK_WAIT_SECONDS\" "
            r"\"\$lock_path\" bash -c '[ \t]*\r?\n"
            r"[ \t]*printf \"acquired\\n\" > \"\$1\"\r?\n"
            r"[ \t]*exec sleep \"\$2\""
        )

        for workflow in DEPLOY_WORKFLOWS:
            with self.subTest(workflow=workflow.name):
                content = workflow.read_text(encoding="utf-8")
                self.assertRegex(content, lock_holder)


if __name__ == "__main__":
    unittest.main()
