"""JSON report: machine readable, stable keys, UTF-8 encoded."""

from __future__ import annotations

import json

from app.models.scan import Scan
from app.services.reports.common import scan_to_dict


def render_json(scan: Scan) -> bytes:
    payload = scan_to_dict(scan)
    return json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
