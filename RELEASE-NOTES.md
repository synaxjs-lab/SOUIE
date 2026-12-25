# SOUIE v1.0.0 — first public release candidate

SOUIE is a lightweight, local-first static code-review and repair tool. Use it to inspect source you own or are authorized to review. No account, subscription, payments, telemetry or project uploads are required.

## Highlights
- Quick, Standard and Deep review modes, bounded scanning and an opt-out memory cache.
- Rule evidence, framework configuration review, dependency inventory, imported advisory matching, diagnostics, severity, weighted coverage and limited-evidence scores.
- Repair Studio: compatible suggestions, exact diff, explicit approval, original backup, rescan and persistent restoration.
- Local history, baseline comparison, review annotations and HTML, JSON, PNG and PDF reports.
- New in v1.0: aggregate-only JSON sharing, full local workspace reset, race-resistant cancellation, non-overwriting desktop exports, strict incomplete-scan CLI option and a packaged-engine self-test.
- Offline source launcher and per-user installer; Debian source package; GitHub Actions recipes for native Windows/Linux builds.
- Read-only mobile HTML viewer. Native Android APK is separate and not included.

## Downloads
Source ZIP requires Python 3.10+; Python 3.12 recommended for native desktop dependencies. Optional Pillow is needed for PNG/PDF. A native installer and portable builds are only available when the corresponding GitHub runner jobs succeed. This release does not contain a signed Windows executable.

## Important
Static checks are limited evidence, not a security certification. Actual graphical and native installer testing, target-device testing, signing and independent review remain release gates. SHA-256 checksums are integrity checks, not publisher authentication. See README, PRIVACY, SECURITY and the release checklist before publishing.
