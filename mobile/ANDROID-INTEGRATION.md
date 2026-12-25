# SOUIE Android integration handoff

SOUIE Desktop 1.0 uses a versioned JSON report (1.5-alpha; older 1.4-alpha
and 1.3-alpha are readable by the supplied viewer). The standalone
report-viewer.html can open an exported JSON report locally in a compatible
browser. It is not an APK or an Android scanning engine. No report has
to be uploaded. Full HTML exported from the desktop is another read-only
mobile option. Native Android behavior is not tested in this environment.

## Prompt for the existing Google AI Studio Android workflow

Build an original Android SOUIE report companion using Kotlin and the standard
Android document picker. Do not replace the desktop engine or claim runtime
verification. User selects a local .json report produced by SOUIE through the
Storage Access Framework. Read at most 5 MiB using a bounded stream, validate
schema_version against 1.3-alpha, 1.4-alpha or 1.5-alpha, validate score as null
or integer 0-100 and coverage as integer 0-100, and reject malformed/oversized
arrays (maximum 1,000 findings). Treat every report field as untrusted plain text;
never render arbitrary HTML, execute scripts, invoke commands or auto-open URLs.
Do not request Internet, broad storage permissions, contacts or account access.
No upload, telemetry, background scanning, bundled vulnerability exploits or
credential-value display. Keep the imported report session-only; offer a clear
report action. Show the project label, engine version, mode, score, coverage,
severity and findings, note that a high score or zero reported matches is not a
security guarantee, and support paginated filtering by severity. Show framework
profiles as advisory evidence, not proof of active framework usage. Show
performance.cache_hits and cache_misses if present. Keep the UI responsive on
older Android devices with lazy lists and a dark/light theme. Use the SOUIE
graphite/mint/violet palette and supplied logo. Handle document-picker
cancellation, invalid JSON, missing optional fields and reports from earlier
versions gracefully. Build unit tests with the supplied synthetic example
reports. No Android scanning, editing or desktop network transport is requested
in this milestone.

The desktop app remains the primary scanning and editing product. APK build,
signing, permission review, and phone testing must be done in Android Studio or
the user's chosen Android development workflow before distribution.
