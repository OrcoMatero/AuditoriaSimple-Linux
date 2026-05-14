#!/usr/bin/env python3
"""
Consolida múltiples JSON generados por linux_audit.main.

Uso:
  python3 scripts/consolidate_results.py ./json_reports ./consolidated_report.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 3:
        print("Uso: consolidate_results.py <directorio_json> <salida_json>")
        return 1

    input_dir = Path(sys.argv[1])
    output_file = Path(sys.argv[2])

    reports = []
    for path in sorted(input_dir.glob("*.json")):
        try:
            reports.append(json.loads(path.read_text(encoding="utf-8")))
        except Exception as exc:
            reports.append({"file": str(path), "error": str(exc)})

    summary = {
        "total_hosts": len(reports),
        "hosts": [],
        "finding_totals": {"high": 0, "medium": 0, "info": 0},
    }

    for report in reports:
        meta = report.get("metadata", {})
        sec = report.get("security", {})
        sec_summary = sec.get("summary", {})
        summary["hosts"].append({
            "hostname": meta.get("hostname"),
            "started_at": meta.get("started_at"),
            "is_root": meta.get("is_root"),
            "security_summary": sec_summary,
        })
        for sev in ("high", "medium", "info"):
            summary["finding_totals"][sev] += int(sec_summary.get(sev, 0) or 0)

    output = {"summary": summary, "reports": reports}
    output_file.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[OK] Consolidado generado: {output_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
