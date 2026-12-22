# Contest Gallery XSS — Patchstack Novelty Check (2026-12-22)

## Patchstack Database
Fetched from https://patchstack.com/database/Wordpress/Plugin/contest-gallery, parsed `__NUXT_DATA__`.

- **53 vulnerabilities listed.** Newest entries:
  - CVE-2026-140999 (XSS, <34.0.6, fixed 34.0.6, disclosed 2026-12-03)
  - CVE-2026-140995 (XSS/reflected, <34.0.6, 2026-12-03)
  - CVE-2026-118041 (Author+ Arbitrary File Upload, <34.0.3)
  - CVE-2026-107447 (unauth vote bypass, <34.0.1)
  - CVE-2026-111837 (XSS, <=34.0.1, fixed 34.0.2, 2026-10-19)
- **NO entry affects 35.0.0 or 35.0.1.** Latest fixed version anywhere in the DB is 34.0.6.
- Raw page saved: `reference/patchstack-cg-db.html`

## Version-Diff Novelty Evidence

Downloaded and diffed public archives from downloads.wordpress.org:
30.0.6, 30.0.7, 34.0.1, 34.0.2, 34.0.5, 34.0.6 vs audited 35.0.1.

### Finding 1: JS Sink Byte-Identical
`setInfoGalleryDiv` (the vulnerable JS sink) is **BYTE-IDENTICAL** across 30.0.6, 30.0.7, 34.0.1, 34.0.2, 34.0.5, 34.0.6. Version 35.0.1 differs only by removal of an `isUserGallery` addClass line (cosmetic). The vulnerable url-f branch (`indexOf("http")` check + `.wrap(<a class="cg_gallery_info_href" href="...">)`) is present in ALL versions.

### Finding 2: 30.0.6→30.0.7 (CVE-2026-65447 fix)
14 files changed (ajax-functions-backend, cg-general-frontend, cg-prepare-data-for-frontend, entry-view.php, gallery-view.php, etc.). min.js changed but **NOT in setInfoGalleryDiv**. users-upload-check.php **NOT** in the changed list.

### Finding 3: 34.0.1→34.0.2 (CVE-2026-111837 fix)
Huge feature release. setInfoGalleryDiv byte-identical. users-upload-check.php diff has **ZERO changes** to ft/f_input_id/Field_Type/'url' handling.

### Finding 4: 34.0.5→34.0.6 (CVE-2026-140999 + CVE-2026-140995 fixes, Dec 3)
- (a) url-query-helpers.php — reflected XSS via add_query_arg (allowlist regex + rawurlencode) = CVE-2026-140995
- (b) v10-get-data.php — `$_GET['test']` routed through passthrough allowlist + `esc_url($pageGalleries)` = likely CVE-2026-140999 fix
- (c) Feature changes (upload transport limits, gallery card titles, admin UI)
- users-upload-check.php change was a trivial hidden-input echo
- min.js changed but **NOT in setInfoGalleryDiv**
- cg-json-upload-form-info-data-files-new.php **NOT changed** in any of these releases

## Conclusion

Across all four 2026 stored-XSS security releases checked (30.0.7, 34.0.2, 34.0.6 — covering CVE-2026-65447, -61986, -111837, -140999, -140995), the vendor **never modified**:
1. The upload insert loop field-type handling (root cause)
2. The JS gallery-grid url-f href sink
3. The image-info JSON generator

Our reproduced chain lives in a code path all recent security releases left untouched, in a version (35.0.1) with no public CVE.

**Residual risk:** Original researchers' report mechanics are not public, so an "incomplete fix of the same report" cannot be 100% excluded. However, all publicly verifiable evidence supports distinctness. Confidence: ~85%.

## VDP Policy Details (from reference/patchstack-cg-policy.html)

- **Qualifying types:** SQL Injection, XSS, RFI/LFI, CSRF, Open Redirect, Bypass, Broken Access Control, Privilege Escalation, Arbitrary File Read/Upload/Delete, Sensitive Data Exposure, RCE, SSRF, DoS, PHP Object Injection, Deserialization, IDOR, CSV Injection, Broken Authentication, Path Traversal, Race Condition
- **Non-qualifying:** CSRF on read-only actions, prerequisite of another vuln, prerequisite of specific/unusual conditions, exotic server configs, missing encryption on sensitive info, spoofing with no serious impact
- **Bounty model:** "Reactive" — case-by-case, "based on worst case exploitation & business criticality"
- **Prize fields:** `unauth_prize` and `subs_prize` are EMPTY (no fixed amounts)
- **Reward language:** "may also earn you rewards" (not guaranteed)
- **24-hour rule:** "must be reported no later than 24 hours after discovery"
- **Exclusivity:** "exclusively through patchstack.com"
- **Active installs:** 900
- **Latest version:** 35.0.1 (last_updated 2026-12-17)
