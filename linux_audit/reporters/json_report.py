from __future__ import annotations

import json
from pathlib import Path


def write_json_report(audit: dict, path: Path) -> None:
    path.write_text(json.dumps(audit, indent=2, ensure_ascii=False), encoding="utf-8")
