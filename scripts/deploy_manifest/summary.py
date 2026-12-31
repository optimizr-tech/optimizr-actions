"""Render a bounded previous-service-image mapping for GitHub Actions summaries."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.deploy_manifest.write import (
    _MAX_PREVIOUS_SERVICE_IMAGES_BYTES,
    _validate_service_images,
)


_EMPTY_SUMMARY = (
    "### Previous service images\n\n"
    "No previous successful service image mapping was recorded.\n"
)


def render_previous_service_images(raw: str) -> str:
    """Validate and render bounded JSON mapping; invalid input fails closed."""
    # The composite action pipes printf '%s\n'; exclude that one framing LF
    # from the serialized-mapping byte limit.
    raw = raw.removesuffix("\n")
    if len(raw.encode("utf-8")) > _MAX_PREVIOUS_SERVICE_IMAGES_BYTES:
        return _EMPTY_SUMMARY
    try:
        parsed: Any = json.loads(raw)
        service_images = _validate_service_images(parsed)
    except (UnicodeError, json.JSONDecodeError, ValueError):
        return _EMPTY_SUMMARY
    if not service_images:
        return _EMPTY_SUMMARY

    lines = ["### Previous service images", ""]
    for service, image in sorted(service_images.items()):
        kind = (
            "registry digest"
            if "@sha256:" in image
            else "local image ID (not pullable from a registry)"
        )
        lines.append(f"- `{service}`: `{image}` ({kind})")
    return "\n".join(lines) + "\n"


def main() -> int:
    raw = sys.stdin.read(_MAX_PREVIOUS_SERVICE_IMAGES_BYTES + 1)
    sys.stdout.write(render_previous_service_images(raw))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
