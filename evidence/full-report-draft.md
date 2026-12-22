# Patchstack VDP report draft — Contest Gallery 35.0.1 stored XSS (field-type confusion)

> Prepared for the researcher to submit via the vendor's Patchstack VDP form:
> https://patchstack.com/database/report/wordpress/plugin/contest-gallery
> WARNING: Wordfence bounty terms require exclusivity ("Company must be the only organization a Researcher submits the Vulnerability to"). Submitting here forfeits Wordfence bounty eligibility for this finding. Choose one program.

**Plugin:** Contest Gallery (WordPress.org slug: contest-gallery)
**Affected version:** 35.0.1 (latest at time of research, 2026-12-22). The vulnerable code is byte-identical in 30.0.6 through 35.0.1 (verified by diffing public version archives), so versions ~30.0.6–35.0.1 are likely affected.
**Vulnerability type:** Authenticated (Subscriber+) Stored Cross-Site Scripting (CWE-79). Unauthenticated when the gallery allows public uploads (RegUserUploadOnly=0).
**CVSS estimate:** AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N ≈ 5.4–6.4 (click-dependent).

## Summary
The frontend upload handler stores form-field entries using the field **type and field ID supplied by the client**, without validating them against the gallery's form-field definitions. An attacker can therefore store an entry row with `Field_Type='url-f'` for a field that is actually a plain text field. The gallery-grid JavaScript renderer treats `url-f` content as a URL and wraps it in `<a href="...">`, checking only `indexOf("http")`. A `javascript:` URI containing the substring `http` inside a JavaScript comment defeats that check, producing a clickable `javascript:` link that executes in the site origin when a visitor clicks the entry title after any JS re-render of the gallery (e.g. using the gallery search box).

## Root cause (3 code defects that chain)
1. **No server-side field-type validation on upload** — `v10/v10-frontend/user_upload/users-upload-check.php`, insert loop (~lines 1255–1560): `$ft = $value` (line ~1265) and `$f_input_id = absint($value)` (line ~1267) are taken directly from `$_POST['form_input']`. The "manipulation check" (lines 533–645) only enforces mandatory/min-char/max-char. `if($ft=='url')` (~line 1438) inserts `Field_Type='url-f'` with the attacker-chosen `f_input_id`. Contrast: the registration flow DOES validate field type/order against definitions (`functions/general/cg-user-functions.php:156-167`).
2. **JSON output trusts the entries row** — `functions/general/json-data/cg-json-upload-form-info-data-files-new.php:136,175`: `field-type` = `$row->Field_Type` and `field-content` = `$row->Short_Text` straight from `wp_contest_gal1ery_entries`; no `esc_url`/scheme validation anywhere in the file.
3. **Weak URL handling in the gallery-grid JS sink** — `v10/v10-js-min/cg_gallery.min.js`, `cgJsClass.gallery.info.setInfoGalleryDiv` (~byte 1222564): for `field-type == "url-f"` the only check is `-1 == field-content.indexOf("http")` before prefixing `http://`; the value is then concatenated into `<a class="cg_gallery_info_href" href="..." target="_href">`. A payload like `javascript:alert(1)//http` contains `http` inside a `//` comment, so no prefix is added and the `javascript:` URI survives into the href. (The edit/update branch assigns `.attr("href", g)` with no check at all.) Note: the PHP single-view renderer and the JS single-view renderer ARE hardened (`esc_url_raw` + `https://` force-prefix) — the gallery-grid JS path was missed.

## Steps to reproduce (verified end-to-end on WordPress 7.2 / PHP 8.3, default gallery configuration)
1. As admin, create a gallery with default settings (this auto-creates a text field "Title", sets it as `Field1IdGalleryView`, and enables `ActivateUpload=1` instant activation). Place `[cg_users_upload id="X"]` and `[cg_gallery id="X"]` on pages.
2. Log in as any Subscriber (default `RegUserUploadOnly=1` requires login; with public uploads enabled no account is needed).
3. Open the upload page, extract the `cg_nonce` (localized `CG1LAction` object) and the `check` hidden input value, and note the Title field's ID from the form HTML.
4. POST to `/wp-admin/admin-ajax.php` (multipart): `action=post_cg_gallery_form_upload`, `cg_nonce`, `check`, `GalleryID`, `cg_upload_action=1`, a valid image file as `data[0][]`, and `form_input[0][]` values: `url`, `<title-field-id>`, `2`, `javascript:opener.window.__cgxss=9//http`.
5. The entry is stored with `Field_Type='url-f'` and auto-activated; `uploads/contest-gallery/gallery-id-X/json/image-info/image-info-<pid>.json` contains `{"<field-id>":{"field-type":"url-f","field-content":"javascript:opener.window.__cgxss=9//http"}}`.
6. As a visitor, open the gallery page and type anything in the gallery search box (any JS re-render works — search/sort/filter). The entry title renders as `<a class="cg_gallery_info_href" href="javascript:opener.window.__cgxss=9//http" target="_href">Title</a>`.
7. Click the title link → the script executes in the gallery page origin (verified: `window.__cgxss` set to 9 on the gallery page via the `_href` context's opener).

**Negative controls (verified):** submitting the same payload with the honest field type `nf` renders plaintext (no link, no execution) — proving the type confusion is what arms the payload; submitting type `url` with a payload lacking the substring `http` gets an `http://` prefix and is inert — proving the `//http` comment defeats the check.

## Impact
Any visitor (including administrators) who triggers a gallery re-render (search/sort/filter) and clicks the entry title executes attacker-controlled JavaScript in the site origin: session-riding actions, admin-level actions if an admin clicks, content injection, credential phishing. Stored, persistent, and triggered through normal gallery usage.

## Suggested fix
1. Validate the submitted field type and field ID against the gallery's form-field definitions server-side in `users-upload-check.php` (mirror the registration flow's validation at `cg-user-functions.php:156-167`); reject mismatches.
2. In `cg-json-upload-form-info-data-files-new.php`, derive `field-type` from the form-field definition, not the entries row, and/or scheme-validate URL content (`esc_url_raw` with allowed protocols) before output.
3. In `setInfoGalleryDiv` (and the edit branch), validate the URL scheme with a proper allowlist (`/^https?:\/\//i` + `esc_url`-equivalent) instead of `indexOf("http")`; build the anchor with DOM APIs (`.attr('href', ...)`) rather than HTML string concatenation.

## Novelty note for triage
No public CVE covers version 35.0.1 (Patchstack DB lists 53 entries for this plugin; newest fixed version is 34.0.6). Diffing public archives shows the vulnerable sink (`setInfoGalleryDiv` url-f branch) is byte-identical in 30.0.6, 30.0.7, 34.0.1, 34.0.2, 34.0.5, 34.0.6 and 35.0.1, and none of the 2026 security releases (30.0.7, 34.0.2, 34.0.6) modified the upload insert-loop type handling, this JS sink, or the image-info JSON generator — their fixes touched other code paths (query-arg reflected XSS, unescaped URL echo, PHP single-view rendering). This appears to be a distinct, previously unreported issue.
