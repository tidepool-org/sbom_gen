# Captured advisory ground truth

Raw advisory API responses committed as evidence so documents that cite them
(KVA, CVE-AUDIT) can be checked against their sources instead of hand-copied
numbers. `tests/test_sbom_helpers.py::TestEvidenceConsistency` enforces
agreement between these captures and the tracked KVA docx.

| File | Source | Fetched (UTC) |
|---|---|---|
| `CVE-2023-39138/nvd.json` | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-39138` | 2026-08-25 |
| `CVE-2023-39138/osv-GHSA-c2cc-3569-6jh2.json` | `https://api.osv.dev/v1/vulns/GHSA-c2cc-3569-6jh2` | 2026-08-25 |

Key facts as captured 2026-08-25:

- CVE-2023-39138 (ZIPFoundation path traversal): NVD CVSS 3.1 base **7.8**,
  vector `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` (local attack vector,
  user interaction required).
- GHSA-c2cc-3569-6jh2: affected `>= 0, < 0.9.18`; first patched version
  **0.9.18**.
- Not listed in the CISA KEV catalog as of 2026-08-25.

To refresh a capture, re-run the source URL above and overwrite the file, then
run the consistency tests.
