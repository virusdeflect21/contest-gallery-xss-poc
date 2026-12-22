# Contest Gallery 35.0.1 — Stored XSS via upload field-type confusion — FULLY REPRODUCED (loopback, 2026-12-22)

Target: Contest Gallery 35.0.1 (WordPress.org, ~900 active installs).
Environment: loopback WordPress 7.2 / PHP 8.3.38 / MariaDB (container local-wordpress-wordpress-1, http://localhost:8080). Plugin installed from the already-downloaded source `bounty-research/candidates/contest-gallery/contest-gallery`. Gallery created via the plugin's own admin creation script (`v10/v10-admin/create-gallery.php` with `cg_create=1`) = **default configuration**. Attacker = existing Subscriber account (default `RegUserUploadOnly=1` requires login; with `RegUserUploadOnly=0` the same request works unauthenticated).

## Reproduced chain (all steps over real HTTP)

1. **Attacker (Subscriber) GETs the public upload page** `[cg_users_upload id="1"]` and extracts:
   - `cg_nonce` from the localized `CG1LAction` object (`"nonce":"1c0182c94c"`),
   - `check` upload-access hash from hidden input `name='check' id='cg_check'` (deterministic per gallery: `cg_hash_function('---cg1lUpload---<gid>---0---')`),
   - field IDs from the form (Title field = ID 3, a **text-f** field; `Field1IdGalleryView=3` by default).
2. **Attacker POSTs** `multipart/form-data` to `/wp-admin/admin-ajax.php`:
   ```
   action=post_cg_gallery_form_upload
   cg_nonce=<nonce>  check=<hash>  GalleryID=1  galeryIDuser=1  cg_upload_action=1
   data[0][]=<valid 1x1 PNG>
   form_input[0][]=url                                  ← claimed field TYPE (client-controlled)
   form_input[0][]=3                                    ← field ID of the admin's TEXT field
   form_input[0][]=2                                    ← field order
   form_input[0][]=javascript:opener.window.__cgxss=9//http   ← payload
   ```
   Headers: `Origin: http://localhost:8080`, session cookies. → HTTP 200.
3. **Server stores the type-confused row** (verified in DB):
   `wp_contest_gal1ery_entries: f_input_id=3, Field_Type='url-f', Short_Text='javascript:opener.window.__cgxss=9//http'`
   — the submitted type `url` was never checked against the field definition (which is `text-f`). Root cause: `users-upload-check.php` insert loop takes `$ft = $value` (line ~1265) and `$f_input_id = absint($value)` (line ~1267) directly from POST; the "manipulation check" (lines 533-645) only enforces mandatory/min/max-char. The registration flow DOES validate types (`functions/general/cg-user-functions.php:156-167`) — the upload flow does not.
4. **Auto-activation** (`ActivateUpload=1` default): main row `Active='1'` immediately.
5. **JSON output** (verified on disk): `uploads/contest-gallery/gallery-id-1/json/image-info/image-info-<pid>.json` =
   `{"3":{"field-type":"url-f","field-title":"Title","field-content":"javascript:opener.window.__cgxss=9\/\/http"}}`
   — `field-type`/`field-content` come from the entries row (`cg-json-upload-form-info-data-files-new.php:136,175`), no `esc_url` anywhere in that file.
6. **Victim flow (real Chromium via Playwright)**: victim opens the public gallery page `[cg_gallery id="1"]` and **uses the gallery search box** (standard feature). The search triggers the full JS re-render: `masonry.init` (full) → `setInfo` → `setInfoGalleryView` → **`setInfoGalleryDiv`** (cg_gallery.min.js ~byte 1222564). Instrumentation log captured the sink running with `a=3, ft=url-f, content=javascript:opener.window.__cgxss=9//http`.
7. **Sink behavior**: the url-f branch checks only `field-content.indexOf("http") === -1` before prefixing `http://`. The payload contains `http` inside a `//` JS comment → no prefix → content is wrapped in:
   `<a class="cg_gallery_info_href" href="javascript:opener.window.__cgxss=9//http" target="_href">Title</a>`
8. **Victim clicks the title link** → the `javascript:` URI executes in the gallery page origin (via the `_href` named context's `opener`). **Canary confirmed: `window.__cgxss === 9` on the gallery page.**

## Negative controls (same session, same search flow)

| Entry | Submitted type | Payload | Rendered | Click result |
|---|---|---|---|---|
| Attack | `url` (confused) on text field 3 | `javascript:opener.window.__cgxss=9//http` | `<a href="javascript:...//http">` | **canary = 9 (XSS)** |
| Control 1 | `nf` (honest text type) | `javascript:opener.window.__cgxss=77//http` | plain `<p>` text, no link | no execution |
| Control 2 | `url` | `javascript:opener.window.__cgxss=88` (no "http") | `<a href="http://javascript:...=88">` (prefixed) | no execution (canary null) |

Control 1 proves the **type confusion** is what arms the payload (honest type → plaintext). Control 2 proves the **`//http` comment** is what defeats the `indexOf("http")` check (without it → `http://` prefix → inert).

## Trigger notes (empirically tested)

- The initial gallery render is PHP-driven and renders the title as **plaintext** (no link) — the vulnerable JS chain does not run on plain page load, hover, sort-select change, page-select, page-2 URL, single-view click, or window resize in the default masonry look.
- The chain DOES run when the gallery **re-renders via JS**: confirmed with the **search box** (typing a query → AJAX re-render → `masonry.init` full → sink). Sort/filter flows share the same re-render path (`cgJsClass.gallery.sorting.change` → `masonry.init(jQuery,a)` when image count ≤ PicsPerSite). Galleries with more images than `PicsPerSite` (20 default) take a paginated path on initial load.
- Impact requires a **victim click** on the entry title link after a re-render (UI:R). The `target="_href"` named context gives the script `window.opener` = the gallery page, so the payload runs in the site origin.

## Minimum role & preconditions

- **Minimum role: Subscriber** on default config (`RegUserUploadOnly=1` default blocks guests at `users-upload-check.php:175`). **Unauthenticated** if the admin sets `RegUserUploadOnly=0` (public uploads) — same request then works with the anonymous shared nonce.
- Preconditions: gallery with public upload form (core functionality), no captcha enabled on the form (default off), `ActivateUpload=1` (default) for instant publication — otherwise the entry publishes when the admin activates it (moderation workflow), at least one form field configured for frontend display (default galleries configure the Title text field as `Field1IdGalleryView`/`Field3IdGalleryView` automatically at creation — `create-gallery.php:489-497,674`), and a victim who triggers a JS re-render (e.g. uses search) and clicks the title.
- Payload constraint: Title field default max-char=100, min-char=3 — payload must fit (38 chars used).

## Evidence artifacts

- DB/JSON verification script: `D:/tmp/cg-repro-inspect.php` (container `/tmp/cg-repro-inspect.php`)
- Browser repro scripts: `D:/tmp/cg-repro-search.py` (successful trigger), `D:/tmp/cg-repro-controls2.py` (negative controls), `D:/tmp/cg-repro-debug7.py` (direct sink invocation)
- Rendered HTML captures: `D:/tmp/cg-gallery-rendered*.html`, `D:/tmp/cg-figure-outer.html`
- Loopback state: plugin active, gallery ID 1, pages `?page_id=16` (upload) and `?page_id=17` (gallery), subscriber `peiwm_subscriber` password set to `CgAudit2026!` for the repro (loopback only).

## Eligibility assessment (unchanged by the repro — still NOT submission-ready)

1. **Wordfence holiday focus**: official banner (retrieved 2026-12-22, saved in `/d/tmp/wf-cg-*.txt`): "Until January 15, we're focused on High Threat Vulnerabilities in software with 1,000+ active installs." Contest Gallery = ~900 installs; stored XSS is not a High Threat class → outside current triage focus until ~Jan 15. Normal Standard scope (stored XSS ≥500 installs, WP.org-listed, unauth/Subscriber) is met on paper.
2. **Duplicate risk**: 4 prior 2026 stored-XSS CVEs on this plugin (CVE-2026-61986 ≤30.0.5, CVE-2026-65447 ≤30.0.6, CVE-2026-111837 Subscriber+ ≤34.0.1, CVE-2026-140999 <34.0.6) with generic descriptions; changelog opaque ("SECURITY: Security hardening"); trac bot-blocked. Wordfence rules: same code-base as previously disclosed/rewarded → no reward; patch bypass within 10 versions → reduced bounty case-by-case. The type-confusion root cause (no field-type validation in the upload insert loop, while registration DOES validate) is a genuinely distinct mechanism from a plain "URL field content" issue, but same-code-base status vs those CVEs cannot be resolved from available public data.
3. **UI:R** (click + re-render trigger) vs prior CVEs rated UI:N — may reduce severity/bounty.
4. Minimum role is **Subscriber** on default config (not unauthenticated) — still in scope for stored XSS at 500+.

**Verdict: fully reproduced, technically solid stored XSS (Subscriber+, default config, natural trigger). Submission timing/eligibility remains the blocker, not the technical evidence.**
