# Version-Diff Summary — Contest Gallery XSS Novelty Evidence

## Versions Diffed
Public archives from downloads.wordpress.org, extracted and compared against audited 35.0.1:
- 30.0.6, 30.0.7 (CVE-2026-65447 fix)
- 34.0.1, 34.0.2 (CVE-2026-111837 fix)
- 34.0.5, 34.0.6 (CVE-2026-140999 + CVE-2026-140995 fixes)
- 35.0.1 (audited version)

## Key Result: Vulnerable Code Path Never Touched

| Code Path | 30.0.6→30.0.7 | 34.0.1→34.0.2 | 34.0.5→34.0.6 | 35.0.1 |
|---|---|---|---|---|
| `setInfoGalleryDiv` url-f branch (JS sink) | **NOT changed** | **NOT changed** | **NOT changed** | Present (cosmetic diff only) |
| `users-upload-check.php` insert-loop type handling | **NOT changed** | **NOT changed** (zero ft/Field_Type changes) | Trivial hidden-input echo only | Present (root cause) |
| `cg-json-upload-form-info-data-files-new.php` | **NOT changed** | **NOT changed** | **NOT changed** | Present (no esc_url) |

## What the Security Releases Actually Fixed

| Release | CVE | What was fixed | What was NOT fixed |
|---|---|---|---|
| 30.0.7 | CVE-2026-65447 | 14 files: ajax-functions-backend, cg-general-frontend, cg-prepare-data-for-frontend, entry-view.php, gallery-view.php | setInfoGalleryDiv, users-upload-check.php insert loop |
| 34.0.2 | CVE-2026-111837 | Huge feature release; setInfoGalleryDiv byte-identical | users-upload-check.php ft/Field_Type handling (zero changes) |
| 34.0.6 | CVE-2026-140999, CVE-2026-140995 | url-query-helpers.php (reflected XSS allowlist), v10-get-data.php (esc_url on back-to-gallery link) | setInfoGalleryDiv, users-upload-check.php, cg-json-upload-form-info-data-files-new.php |

## Conclusion
The vulnerable code path (upload insert-loop type confusion → JSON output → JS gallery-grid href sink) was **never modified** by any of the four 2026 stored-XSS security releases. The bug exists in a code path the vendor has consistently missed across all prior security fixes.

**Confidence:** ~85% that this is a distinct, previously unreported issue. Residual risk: original researchers' report mechanics are not public.
