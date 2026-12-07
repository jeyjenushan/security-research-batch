# Jenushan CVE batch review automation

Copy the archive contents into the root of the **private research repository**. Keep `sha_audit_result.xlsx` at the repository root. This file must be the audited workbook downloaded from the SHA audit artifact.

## Files
- `.github/workflows/audit-shas.yml`: checks that commits and affected paths exist.
- `.github/workflows/scan-candidates.yml`: runs Semgrep CE, Semgrep AppSec, Snyk Code, and CodeQL on both pre-fix and fixed snapshots.
- `scripts/audit_candidate_shas.py`: audit implementation.
- `scripts/build_scan_matrix.py`: makes bounded scan batches from rows with audit_status=PASS.
- `scripts/summarize_scan_artifacts.py`: summarizes SARIF findings.

## Run
1. Ensure `sha_audit_result.xlsx` is at the repository root.
2. Add repository Actions secrets `SEMGREP_APP_TOKEN` and `SNYK_TOKEN`. CodeQL does not need either secret.
3. Push these files to the repository default branch.
4. In Actions, run **Batch CVE scanner comparison** five times, selecting shard 1, then 2, 3, 4, and 5.
5. Download each `scanner-summary-shard-*` artifact and its `scan-*` artifacts.

The scan workflow reports findings; it does not decide that a CVE is present or fixed. Review each result against the candidate file and patch before filling `vuln_present_pre_fix`, `vuln_fixed_post_fix`, and `verification_reason`.
