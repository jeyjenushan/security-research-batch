#!/usr/bin/env python3
"""Audit repository commits and affected paths listed in the filtered workbook."""

import argparse
import concurrent.futures
import os
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path

from openpyxl import load_workbook


def git(git_dir, *args, check=True):
    result = subprocess.run(
        ["git", "--git-dir", str(git_dir), *args],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if check and result.returncode:
        raise RuntimeError(result.stderr.strip() or f"git exited {result.returncode}")
    return result


def clean_path(value):
    return str(value or "").replace("\\", "/").lstrip("/")


def audit_repo(repo, rows, cache_root):
    repo_dir = cache_root / (repo.replace("/", "__") + ".git")
    repo_dir.mkdir(parents=True, exist_ok=True)
    git(repo_dir, "init", "--bare", check=False)
    remote = f"https://github.com/{repo}.git"
    remotes = git(repo_dir, "remote", check=False).stdout.splitlines()
    if "origin" not in remotes:
        git(repo_dir, "remote", "add", "origin", remote)
    else:
        git(repo_dir, "remote", "set-url", "origin", remote)

    shas = {str(row["pre_sha"]) for row in rows if row["pre_sha"]}
    shas |= {str(row["fixed_sha"]) for row in rows if row["fixed_sha"]}
    sha_ok = {}
    sha_errors = {}
    for sha in sorted(shas):
        fetched = git(
            repo_dir,
            "-c", "protocol.version=2",
            "fetch", "--quiet", "--filter=blob:none", "--no-tags", "--depth=1",
            "origin", sha,
            check=False,
        )
        exists = fetched.returncode == 0 and git(
            repo_dir, "cat-file", "-e", f"{sha}^{{commit}}", check=False
        ).returncode == 0
        sha_ok[sha] = exists
        if not exists:
            sha_errors[sha] = fetched.stderr.strip() or "Commit could not be fetched or is not a commit."

    output = []
    for row in rows:
        pre = str(row["pre_sha"] or "")
        fixed = str(row["fixed_sha"] or "")
        pre_path = clean_path(row["pre_path"])
        fixed_path = clean_path(row["fixed_path"])
        pre_path_ok = bool(pre and pre_path and sha_ok.get(pre)) and bool(
            git(repo_dir, "ls-tree", "-r", "--name-only", pre, "--", pre_path, check=False).stdout.strip()
        )
        fixed_path_ok = bool(fixed and fixed_path and sha_ok.get(fixed)) and bool(
            git(repo_dir, "ls-tree", "-r", "--name-only", fixed, "--", fixed_path, check=False).stdout.strip()
        )
        diff_names = ""
        if sha_ok.get(pre) and sha_ok.get(fixed):
            diff_names = git(
                repo_dir, "diff", "--name-status", "-M", pre, fixed, "--", pre_path, fixed_path, check=False
            ).stdout.strip()

        parent_line = ""
        if sha_ok.get(fixed):
            parent_line = git(repo_dir, "show", "-s", "--format=%P", fixed, check=False).stdout.strip()
        is_direct_parent = bool(pre and parent_line and pre in parent_line.split())

        notes = []
        checklist_pair = row.get("checklist_pair")
        metadata_matches = checklist_pair == (row["repo"], row["pre_sha"], row["fixed_sha"])
        if not metadata_matches:
            notes.append("repo or SHA values differ from this record's checklist row")
        if not sha_ok.get(pre):
            notes.append(f"pre-fix SHA unavailable: {sha_errors.get(pre, 'missing SHA')}")
        if not sha_ok.get(fixed):
            notes.append(f"fixed SHA unavailable: {sha_errors.get(fixed, 'missing SHA')}")
        if sha_ok.get(pre) and not pre_path_ok:
            notes.append(f"pre-fix path not found: {pre_path}")
        if sha_ok.get(fixed) and not fixed_path_ok:
            notes.append(f"fixed path not found: {fixed_path}")
        if sha_ok.get(pre) and sha_ok.get(fixed) and not is_direct_parent:
            notes.append("pre-fix SHA is not a direct parent of fixed SHA; review whether this is the intended vulnerable baseline")
        status = "PASS" if metadata_matches and sha_ok.get(pre) and sha_ok.get(fixed) and pre_path_ok and fixed_path_ok else "REVIEW"
        output.append({
            "candidate_id": row["candidate_id"],
            "sheet_metadata_match": "yes" if metadata_matches else "no",
            "pre_sha_exists": "yes" if sha_ok.get(pre) else "no",
            "fixed_sha_exists": "yes" if sha_ok.get(fixed) else "no",
            "pre_path_exists": "yes" if pre_path_ok else "no",
            "fixed_path_exists": "yes" if fixed_path_ok else "no",
            "pre_is_direct_parent": "yes" if is_direct_parent else "no",
            "affected_file_diff": diff_names or "no change reported for supplied paths",
            "audit_status": status,
            "audit_notes": "; ".join(notes),
        })
    return output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("workbook", help="Filtered Jenushan workbook")
    parser.add_argument("output", help="Path for the audited workbook")
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    source = Path(args.workbook)
    wb = load_workbook(source)
    candidates = wb["validation_candidates"]
    headers = {c.value: c.column for c in candidates[1]}
    required = ["candidate_id", "record_id", "github_repo", "parent_sha", "fixed_sha", "pre_fix_rel_path", "post_fix_rel_path"]
    missing = [name for name in required if name not in headers]
    if missing:
        raise SystemExit("Missing workbook columns: " + ", ".join(missing))

    reviewer_sheet = wb["record_verification_checklist"]
    reviewer_headers = {c.value: c.column for c in reviewer_sheet[2]}
    reviewer_ids = {
        reviewer_sheet.cell(r, reviewer_headers["record_id"]).value
        for r in range(3, reviewer_sheet.max_row + 1)
        if reviewer_sheet.cell(r, reviewer_headers["Reviewer"]).value == "Jenushan"
    }
    checklist_values = {}
    for r in range(3, reviewer_sheet.max_row + 1):
        if reviewer_sheet.cell(r, reviewer_headers["Reviewer"]).value == "Jenushan":
            record_id = reviewer_sheet.cell(r, reviewer_headers["record_id"]).value
            checklist_values[record_id] = (
                reviewer_sheet.cell(r, reviewer_headers["github_repo"]).value,
                reviewer_sheet.cell(r, reviewer_headers["parent_sha"]).value,
                reviewer_sheet.cell(r, reviewer_headers["fixed_sha"]).value,
            )

    repo_rows = defaultdict(list)
    candidate_rows = {}
    for r in range(2, candidates.max_row + 1):
        values = {name: candidates.cell(r, col).value for name, col in headers.items()}
        if values["record_id"] not in reviewer_ids:
            continue
        entry = {
            "candidate_id": values["candidate_id"],
            "repo": values["github_repo"],
            "pre_sha": values["parent_sha"],
            "fixed_sha": values["fixed_sha"],
            "checklist_pair": checklist_values.get(values["record_id"]),
            "pre_path": values["pre_fix_rel_path"],
            "fixed_path": values["post_fix_rel_path"],
        }
        repo_rows[values["github_repo"]].append(entry)
        candidate_rows[values["candidate_id"]] = r

    result_by_id = {}
    with tempfile.TemporaryDirectory(prefix="sha-audit-") as tmp:
        cache = Path(tmp)
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = {
                pool.submit(audit_repo, repo, rows, cache): repo
                for repo, rows in repo_rows.items()
            }
            for future in concurrent.futures.as_completed(futures):
                repo = futures[future]
                try:
                    for result in future.result():
                        result_by_id[result["candidate_id"]] = result
                except Exception as exc:
                    for row in repo_rows[repo]:
                        result_by_id[row["candidate_id"]] = {
                            "audit_status": "REVIEW",
                            "audit_notes": f"Repository audit error: {exc}",
                        }

    audit_fields = [
        "sheet_metadata_match", "pre_sha_exists", "fixed_sha_exists", "pre_path_exists", "fixed_path_exists",
        "pre_is_direct_parent", "affected_file_diff", "audit_status", "audit_notes",
    ]
    for field in audit_fields:
        if field not in headers:
            candidates.cell(1, candidates.max_column + 1, field)
            headers[field] = candidates.max_column
    for candidate_id, row_num in candidate_rows.items():
        result = result_by_id.get(candidate_id, {"audit_status": "REVIEW", "audit_notes": "No audit result."})
        for field in audit_fields:
            candidates.cell(row_num, headers[field], result.get(field, ""))

    summary = wb.create_sheet("sha_audit_summary") if "sha_audit_summary" not in wb.sheetnames else wb["sha_audit_summary"]
    summary.delete_rows(1, summary.max_row)
    summary.append(["Metric", "Count"])
    summary.append(["Jenushan CVE records", len(reviewer_ids)])
    summary.append(["Candidate files audited", len(candidate_rows)])
    summary.append(["Repositories audited", len(repo_rows)])
    summary.append(["PASS candidate files", sum(1 for x in result_by_id.values() if x.get("audit_status") == "PASS")])
    summary.append(["REVIEW candidate files", sum(1 for x in result_by_id.values() if x.get("audit_status") != "PASS")])
    wb.save(args.output)
    print(f"Audited {len(candidate_rows)} candidate rows across {len(repo_rows)} repositories.")
    print(f"Saved: {args.output}")


if __name__ == "__main__":
    main()
