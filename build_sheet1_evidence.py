#!/usr/bin/env python3
"""Build a compact pre-fix/fixed source evidence ZIP without cloning repositories.

Reads the Jenushan rows from the supplied workbook, downloads only the listed
affected files at their exact SHAs from raw.githubusercontent.com, and writes
one unified diff and metadata record per candidate file.
"""

import argparse
import concurrent.futures
import csv
import difflib
import io
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import PurePosixPath

from openpyxl import load_workbook


MAX_FILE_BYTES = 8 * 1024 * 1024
RETRYABLE_HTTP = {408, 425, 429, 500, 502, 503, 504}


def text(value):
    return "" if value is None else str(value).strip()


def safe_id(value):
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", text(value))
    return cleaned or "unknown"


def clean_repo(value):
    parts = text(value).split("/")
    if len(parts) != 2 or any(not p or p in {".", ".."} for p in parts):
        raise ValueError(f"Invalid GitHub repository: {value!r}")
    return "/".join(parts)


def clean_repo_path(value):
    raw = text(value).replace("\\", "/").lstrip("/")
    path = PurePosixPath(raw)
    if not raw or any(part in {".", ".."} for part in path.parts):
        raise ValueError(f"Unsafe or empty repository path: {value!r}")
    return path.as_posix()


def raw_url(repo, sha, path):
    quoted_path = urllib.parse.quote(path, safe="/")
    return f"https://raw.githubusercontent.com/{repo}/{urllib.parse.quote(sha, safe='')}/{quoted_path}"


def fetch_file(repo, sha, path):
    url = raw_url(repo, sha, path)
    last_message = "download failed"
    for attempt in range(5):
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "CVE-sheet1-evidence-builder/1.0"},
        )
        try:
            with urllib.request.urlopen(request, timeout=45) as response:
                data = response.read(MAX_FILE_BYTES + 1)
                if len(data) > MAX_FILE_BYTES:
                    return None, "too_large"
                return data, "ok"
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None, "not_found"
            last_message = f"http_{exc.code}"
            if exc.code not in RETRYABLE_HTTP:
                return None, last_message
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_message = f"network_error: {exc}"
        if attempt < 4:
            time.sleep(min(2 ** attempt, 12))
    return None, last_message


def load_candidates(workbook_path, reviewer):
    wb = load_workbook(workbook_path, read_only=True, data_only=True)
    if "validation_candidates" not in wb.sheetnames or "record_verification_checklist" not in wb.sheetnames:
        raise SystemExit("Workbook must contain validation_candidates and record_verification_checklist sheets.")

    checklist = wb["record_verification_checklist"]
    checklist_rows = list(checklist.iter_rows(values_only=True))
    if len(checklist_rows) < 2:
        raise SystemExit("The checklist sheet is missing its header row.")
    checklist_headers = {text(name): i for i, name in enumerate(checklist_rows[1]) if name is not None}
    required_check = {"record_id", "Reviewer"}
    missing = required_check - set(checklist_headers)
    if missing:
        raise SystemExit("Checklist missing columns: " + ", ".join(sorted(missing)))
    assigned = {
        text(row[checklist_headers["record_id"]])
        for row in checklist_rows[2:]
        if len(row) > max(checklist_headers.values())
        and text(row[checklist_headers["Reviewer"]]).casefold() == reviewer.casefold()
    }

    sheet = wb["validation_candidates"]
    rows = list(sheet.iter_rows(values_only=True))
    if not rows:
        return []
    headers = {text(name): i for i, name in enumerate(rows[0]) if name is not None}
    required = {
        "candidate_id", "record_id", "github_repo", "parent_sha", "fixed_sha",
        "pre_fix_rel_path", "post_fix_rel_path",
    }
    missing = required - set(headers)
    if missing:
        raise SystemExit("Candidate sheet missing columns: " + ", ".join(sorted(missing)))

    output = []
    for row in rows[1:]:
        if not row or text(row[headers["record_id"]]) not in assigned:
            continue
        get = lambda key: row[headers[key]] if headers[key] < len(row) else None
        try:
            item = {
                "candidate_id": text(get("candidate_id")),
                "record_id": text(get("record_id")),
                "primary_cwe": text(get("primary_cwe")) if "primary_cwe" in headers else "",
                "repo": clean_repo(get("github_repo")),
                "pre_sha": text(get("parent_sha")),
                "fixed_sha": text(get("fixed_sha")),
                "pre_path": clean_repo_path(get("pre_fix_rel_path")),
                "fixed_path": clean_repo_path(get("post_fix_rel_path")),
            }
            if not all(item[key] for key in ("candidate_id", "record_id", "pre_sha", "fixed_sha")):
                raise ValueError("missing candidate ID, record ID, or SHA")
            output.append(item)
        except ValueError as exc:
            output.append({
                "candidate_id": text(row[headers["candidate_id"]]),
                "record_id": text(row[headers["record_id"]]),
                "input_error": str(exc),
            })
    return output


def make_zip(workbook_path, output_zip, reviewer, workers):
    candidates = load_candidates(workbook_path, reviewer)
    if not candidates:
        raise SystemExit(f"No candidate rows assigned to {reviewer!r} were found.")

    tasks = {}
    for item in candidates:
        if "input_error" in item:
            continue
        for side, sha_key, path_key in (
            ("pre", "pre_sha", "pre_path"),
            ("fixed", "fixed_sha", "fixed_path"),
        ):
            key = (item["repo"], item[sha_key], item[path_key])
            tasks[key] = None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        future_to_key = {
            pool.submit(fetch_file, repo, sha, path): (repo, sha, path)
            for repo, sha, path in tasks
        }
        for future in concurrent.futures.as_completed(future_to_key):
            key = future_to_key[future]
            try:
                tasks[key] = future.result()
            except Exception as exc:
                tasks[key] = (None, f"download_error: {exc}")

    manifest = []
    output_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        archive.write(workbook_path, "input_workbook.xlsx")
        archive.writestr(
            "README.txt",
            "CVE Sheet 1 review evidence\n"
            "Each candidate folder contains the listed pre-fix and fixed source files, a unified diff when both files were fetched, and metadata.json.\n"
            "This package is evidence for review; it does not automatically decide whether a CVE is present or fixed.\n",
        )

        for item in candidates:
            record = safe_id(item.get("record_id"))
            candidate = safe_id(item.get("candidate_id"))
            root = f"evidence/{record}/{candidate}"
            metadata = dict(item)
            pre_data = fixed_data = None
            statuses = {}
            if "input_error" not in item:
                for side, sha_key, path_key in (
                    ("pre", "pre_sha", "pre_path"),
                    ("fixed", "fixed_sha", "fixed_path"),
                ):
                    key = (item["repo"], item[sha_key], item[path_key])
                    data, status = tasks[key]
                    statuses[f"{side}_fetch_status"] = status
                    if side == "pre":
                        pre_data = data
                    else:
                        fixed_data = data
                    if data is not None:
                        target = f"{root}/{side}_fix/{item[path_key]}"
                        archive.writestr(target, data)

            metadata.update(statuses)
            if pre_data is not None and fixed_data is not None:
                pre_text = pre_data.decode("utf-8", errors="replace")
                fixed_text = fixed_data.decode("utf-8", errors="replace")
                diff = difflib.unified_diff(
                    pre_text.splitlines(keepends=True),
                    fixed_text.splitlines(keepends=True),
                    fromfile=f"{item['repo']}@{item['pre_sha']}:{item['pre_path']}",
                    tofile=f"{item['repo']}@{item['fixed_sha']}:{item['fixed_path']}",
                )
                archive.writestr(f"{root}/diff.patch", "".join(diff))
                metadata["diff_status"] = "generated"
            else:
                metadata["diff_status"] = "not_generated_missing_source"

            archive.writestr(f"{root}/metadata.json", json.dumps(metadata, indent=2, ensure_ascii=False))
            manifest.append({
                "record_id": item.get("record_id", ""),
                "candidate_id": item.get("candidate_id", ""),
                "repo": item.get("repo", ""),
                "pre_sha": item.get("pre_sha", ""),
                "fixed_sha": item.get("fixed_sha", ""),
                "pre_path": item.get("pre_path", ""),
                "fixed_path": item.get("fixed_path", ""),
                "pre_fetch_status": metadata.get("pre_fetch_status", "input_error"),
                "fixed_fetch_status": metadata.get("fixed_fetch_status", "input_error"),
                "diff_status": metadata.get("diff_status", "input_error"),
            })

        buffer = io.StringIO(newline="")
        writer = csv.DictWriter(buffer, fieldnames=list(manifest[0].keys()))
        writer.writeheader()
        writer.writerows(manifest)
        archive.writestr("manifest.csv", buffer.getvalue())

    print(f"Packaged {len(candidates)} candidate file rows for reviewer {reviewer}.")
    print(f"Saved evidence ZIP: {output_zip}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workbook", help="Filtered Excel workbook containing both review sheets")
    parser.add_argument("output_zip", help="Destination ZIP file")
    parser.add_argument("--reviewer", default="Jenushan", help="Reviewer name in checklist (default: Jenushan)")
    parser.add_argument("--workers", type=int, default=6, help="Parallel raw-file downloads (default: 6)")
    args = parser.parse_args()
    make_zip(
        workbook_path=__import__("pathlib").Path(args.workbook),
        output_zip=__import__("pathlib").Path(args.output_zip),
        reviewer=args.reviewer,
        workers=args.workers,
    )


if __name__ == "__main__":
    main()
