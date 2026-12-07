# CVE candidate SHA audit setup

Copy the contents of this archive into the root of the private research repository.
The workbook must be named `jenushan_validation_candidates.xlsx` in that repository root.

The workflow checks the assigned records? Git commit availability and affected file paths. It produces `sha_audit_result.xlsx` as a downloadable Actions artifact. Rows marked REVIEW need human review before scanners run.

Required destinations:
- `.github/workflows/audit-shas.yml`
- `scripts/audit_candidate_shas.py`
