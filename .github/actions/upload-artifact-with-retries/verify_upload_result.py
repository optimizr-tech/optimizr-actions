"""Require at least one successful artifact upload attempt."""

from __future__ import annotations

import os
import sys


def verify_upload_outcomes(outcomes: tuple[str, ...]) -> tuple[bool, int | None]:
    """Return whether any attempt succeeded and its one-based index."""
    for index, outcome in enumerate(outcomes, start=1):
        if outcome == "success":
            return True, index
    return False, None


def main() -> int:
    outcomes = tuple(
        os.environ.get(f"UPLOAD_{index}_OUTCOME", "skipped") for index in range(1, 4)
    )
    succeeded, attempt = verify_upload_outcomes(outcomes)
    if succeeded:
        print(f"Required artifact upload succeeded on attempt {attempt} of 3")
        return 0

    print(
        "::error::Required artifact upload failed after 3 attempts; "
        "the deploy job remains failed",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
