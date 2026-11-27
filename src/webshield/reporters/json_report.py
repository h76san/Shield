"""JSON report."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime, timezone

from webshield import __version__
from webshield.models import ScanReport


def render_json(reports: Sequence[ScanReport]) -> str:
    """Stable, machine-readable output (``schema_version`` bumps on breaking changes)."""
    doc = {
        "schema_version": 1,
        "webshield_version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "reports": [r.to_dict() for r in reports],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
