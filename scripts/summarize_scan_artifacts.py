#!/usr/bin/env python3
"""Summarize per-snapshot SARIF artifacts into a review-friendly CSV."""

import csv
import json
import sys
from pathlib import Path


def sarif_count(path):
    if not path.exists():
        return "not produced"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return sum(len(run.get("results", [])) for run in data.get("runs", []))
    except Exception as exc:
        return f"unreadable: {exc}"


def main():
    root = Path(sys.argv[1])
    output = Path(sys.argv[2])
    columns = [
        "snapshot_id", "repo", "sha", "sides", "record_ids", "candidate_ids",
        "semgrep_ce_findings", "semgrep_appsec_findings", "snyk_code_findings", "codeql_findings",
    ]
    with output.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        metadata_files = sorted(root.glob("scan-*/snapshot.json"))
        metadata_files.extend(
            path for path in sorted(root.glob("scan-*/reports/snapshot.json"))
            if path not in metadata_files
        )
        for metadata in metadata_files:
            base = metadata.parent
            try:
                item = json.loads(metadata.read_text(encoding="utf-8"))
            except Exception as exc:
                item = {"snapshot_id": metadata.parent.parent.name, "audit_error": str(exc)}
            codeql_files = list((base / "codeql").glob("*.sarif")) if (base / "codeql").exists() else []
            counts = [sarif_count(p) for p in codeql_files]
            codeql_results = sum(counts) if counts and all(isinstance(x, int) for x in counts) else (
                ";".join(str(x) for x in counts) if counts else "not produced"
            )
            writer.writerow({
                "snapshot_id": item.get("snapshot_id", ""),
                "repo": item.get("repo", ""),
                "sha": item.get("sha", ""),
                "sides": ";".join(item.get("sides", [])),
                "record_ids": ";".join(item.get("record_ids", [])),
                "candidate_ids": ";".join(item.get("candidate_ids", [])),
                "semgrep_ce_findings": sarif_count(base / "semgrep-ce.sarif"),
                "semgrep_appsec_findings": sarif_count(base / "semgrep-appsec.sarif"),
                "snyk_code_findings": sarif_count(base / "snyk-code.sarif"),
                "codeql_findings": codeql_results,
            })
    print(f"Wrote summary to {output}")


if __name__ == "__main__":
    main()
