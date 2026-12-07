#!/usr/bin/env python3
"""Build one bounded GitHub Actions matrix shard from an audited workbook."""

import argparse
import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path

from openpyxl import load_workbook


LANGUAGE_BY_SUFFIX = {
    ".py": "python",
    ".js": "javascript-typescript",
    ".jsx": "javascript-typescript",
    ".ts": "javascript-typescript",
    ".tsx": "javascript-typescript",
    ".java": "java-kotlin",
    ".kt": "java-kotlin",
    ".kts": "java-kotlin",
    ".c": "c-cpp",
    ".h": "c-cpp",
    ".cc": "c-cpp",
    ".cpp": "c-cpp",
    ".cxx": "c-cpp",
    ".hpp": "c-cpp",
    ".cs": "csharp",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".swift": "swift",
    ".rs": "rust",
}


def cell(row, indices, key):
    return row[indices[key]] if key in indices else None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("workbook")
    parser.add_argument("--shard", type=int, required=True)
    parser.add_argument("--shards", type=int, default=5)
    args = parser.parse_args()
    if args.shard < 1 or args.shard > args.shards:
        raise SystemExit(f"--shard must be between 1 and {args.shards}")

    wb = load_workbook(Path(args.workbook), read_only=True, data_only=True)
    check_rows = list(wb["record_verification_checklist"].values)
    ch = {name: i for i, name in enumerate(check_rows[1])}
    assigned = {
        row[ch["record_id"]]
        for row in check_rows[2:]
        if row[ch["Reviewer"]] == "Jenushan"
    }

    candidate_rows = list(wb["validation_candidates"].values)
    h = {name: i for i, name in enumerate(candidate_rows[0])}
    snapshots = {}
    skipped = 0
    for row in candidate_rows[1:]:
        if cell(row, h, "record_id") not in assigned:
            continue
        if cell(row, h, "audit_status") != "PASS":
            skipped += 1
            continue
        repo = str(cell(row, h, "github_repo") or "")
        candidate_id = str(cell(row, h, "candidate_id") or "")
        record_id = str(cell(row, h, "record_id") or "")
        for side, sha_key, path_key in (
            ("pre", "parent_sha", "pre_fix_rel_path"),
            ("fixed", "fixed_sha", "post_fix_rel_path"),
        ):
            sha = str(cell(row, h, sha_key) or "")
            path = str(cell(row, h, path_key) or "").replace("\\", "/").lstrip("/")
            if not repo or not sha or not path or ".." in Path(path).parts:
                skipped += 1
                continue
            key = (repo, sha)
            entry = snapshots.setdefault(key, {
                "repo": repo,
                "sha": sha,
                "sides": set(),
                "record_ids": set(),
                "candidate_ids": set(),
                "paths": set(),
                "languages": set(),
            })
            entry["sides"].add(side)
            entry["record_ids"].add(record_id)
            entry["candidate_ids"].add(candidate_id)
            entry["paths"].add(path)
            suffix = Path(path).suffix.lower()
            if suffix in LANGUAGE_BY_SUFFIX:
                entry["languages"].add(LANGUAGE_BY_SUFFIX[suffix])

    items = []
    for (repo, sha), entry in sorted(snapshots.items()):
        snap_id = hashlib.sha256(f"{repo}@{sha}".encode()).hexdigest()[:12]
        items.append({
            "snapshot_id": snap_id,
            "repo": repo,
            "sha": sha,
            "sides": sorted(entry["sides"]),
            "record_ids": sorted(entry["record_ids"]),
            "candidate_ids": sorted(entry["candidate_ids"]),
            "paths": sorted(entry["paths"]),
            "codeql_languages": ",".join(sorted(entry["languages"])),
        })

    chunk = math.ceil(len(items) / args.shards) if items else 0
    start = (args.shard - 1) * chunk
    shard_items = items[start:start + chunk] if chunk else []
    print(json.dumps({"include": shard_items}, separators=(",", ":")))
    print(
        f"Selected shard {args.shard}/{args.shards}: {len(shard_items)} snapshots; "
        f"total {len(items)} unique repo/SHA snapshots; skipped {skipped} non-PASS or incomplete rows.",
        file=__import__("sys").stderr,
    )


if __name__ == "__main__":
    main()
