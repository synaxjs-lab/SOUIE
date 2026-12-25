# SOUIE v0.3 practice project — fictional data only

Do not execute this source or install its fictional packages. It is designed only to test SOUIE.

1. In the desktop workspace select this folder.
2. Expand **Optional advisory snapshot**; load the full path to the adjacent **examples/synthetic-advisories.json**.
3. Run Standard verification.
4. Findings should report 4 review flags for the settings and interface files. Dependencies should show 2 exact versions and 1 invented advisory match.
5. Open the flagged debug settings or UI code in Repair Studio and edit a copy of the file, then preview and save with approval.
6. Re-verification should show fewer relevant flags, but the fictional dependency match remains until the inventory changes. Restore the original through current-session history.

The advisory is fabricated and does not claim that any real package has a vulnerability. For real use, import trusted, current OSV JSON records separately. SOUIE currently compares only explicitly listed affected versions; it does not interpret ranges or prove dependency safety.
