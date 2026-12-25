# souie. / SOUIE v1.0.0

**Code is generated. Trust is verified.**

An original free, local-first software verification and repair proof of concept. SOUIE reviews a project folder or ZIP, records limited static evidence and generates local reports. Repair Studio lets you review and explicitly approve edits to findings in real local folders. It is not a penetration-testing tool, vulnerability certification, or automated release approval.

## What actually works in this source release

- Python core and CLI: bounded, read-only analysis without executing project code, uploading files or extracting ZIPs.
- 25 narrow review rules covering secrets, debug settings, TLS, JWT options, CSRF exemptions, explicit open permissions, cookie settings, constructed SQL, deserialization, evaluation, browser rendering, storage and configuration. JavaScript/TypeScript checks use a bounded JSX-aware lexer that separates markup text, strings, comments and nested template expressions. The engine additionally reviews SQL-shaped concatenation/interpolation in query-style script calls.
- 32 total weighted controls: 25 implemented static rules and seven intentionally unverified areas. Known partial scans show a labelled limited-evidence score when enough checks complete; unknown inventory or truncated findings still withhold scores. File-level diagnostics identify skipped paths and reasons. Scores are not comparable across rule-catalogue versions.
- Dependency inventory for npm lockfile v2/v3 and simple exact Python requirements pins; optional local OSV JSON snapshot import with exact listed-version matches, separate from the static score. No bundled live vulnerability database.
- Real report score, weighted coverage, severity counts, source locations and defensive recommendations.
- PNG infographic and single-page PDF summary (Pillow), standalone full HTML and JSON exports.
- Desktop UI with a private loopback transport independent of pywebviewready, folder/ZIP picker and manual path fallback, search/filter, light/dark appearance, and responsive workspace.
- Windows and Linux packaging workflows and automated tests.
- Built-in synthetic demonstration that runs the real engine locally.
- Repair Studio: finding-linked local editor, source-line jump, deterministic suggestions for eight narrowly matched repair families (including Python settings, explicit dotenv and JS properties, and reviewable DOM plain-text rendering), complete diff, explicit approval, persistent original backup, re-verification and conflict-checked restore. No edits during scanning.

## v1.0.0 — first intended public release

This is a versioned release candidate prepared for GitHub distribution. No public release, signed native installer, Android APK, website, analytics or payments are supplied by this archive. Product release approval still requires the platform tests in the checklist.

- New analysis clears the engine-side current report, repair draft and selection. **Clear workspace** additionally discards cached syntax results and the session advisory snapshot and reloads the UI, with confirmation. On-disk backups, reports and history remain.
- In Reports, **Save aggregate JSON** produces an allowlisted shareable summary (score, coverage and aggregate counts). Full reports can disclose project metadata; review them before sharing.
- Desktop report exports use exclusive creation so they never replace existing reports or source files. Choose a new filename. CLI export retains its explicit output-path behavior.
- Cancellation is checked before publishing results; cancelled work cannot become a saved report. Drive roots and selected symbolic/reparse roots are rejected.
- CLI: `--require-complete` returns exit code 3 when supported analysis or known inventory is incomplete or findings are truncated. It is not a security approval.
- Built-in `python desktop_launcher.py --self-test` performs an isolated demo and loopback asset check without displaying a GUI.

See [PRIVACY.md](PRIVACY.md), [SECURITY.md](SECURITY.md), [RELEASE-NOTES.md](RELEASE-NOTES.md) and [docs/GITHUB-RELEASE.md](docs/GITHUB-RELEASE.md).

## Combined milestones: v0.7 + v0.8 + v0.9

| Milestone | Delivered |
|---|---|
| v0.7 Repair Studio | File-based repair queue, compose compatible suggestions into one draft, all-rule before/after review, exact diff and explicit approval, persistent restore history with conflict checks. |
| v0.8 Performance | Bounded session-only content cache, Deep mode, prioritized configuration discovery, timing overview, 40-finding page size, existing reduced-motion and light/dark UI. |
| v0.9 Distribution | Windows per-user source install/uninstall, automatic local-browser fallback, Windows native installer build recipe, Debian source package builder, mobile offline report viewer, Android integration prompt, and release checklist. |

The scanner remains static and local. No network scanning, source execution, automatic writes, subscription or account. No automatic updates are installed; each release is a separate version folder. The v0.6 framework profile and catalogue are retained in v1.0.

## Windows: fastest launch from source

1. Extract the entire ZIP into **SOUIE-v1.0.0**. Keep the old version alongside it if already installed.
2. Double-click **Start-Windows.cmd**. It checks the current and known older SOUIE virtual environments, then installed Python 3.10 or newer. A native WebView is attempted if supported; otherwise the system browser opens a session-authorized loopback UI. Browser mode, CLI, JSON and HTML require only Python. Pillow is optional for PNG/PDF.
3. Click **Explore sample analysis**, then try a copy of the included `examples/repair-lab`.

If the launcher does not find a Python interpreter, check `py --list`. From PowerShell:
 
```powershell
py -B .\desktop_launcher.py --auto
```

To force the browser fallback, use `py -B .\desktop_launcher.py --browser`. Keep PowerShell open; press Ctrl+C to stop the local process. If a native folder picker is unavailable, use **Use path** and paste the full folder path from File Explorer. No project source is sent to the internet.

Optional native window setup (Python 3.12 recommended; internet needed only to install libraries):

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-desktop.txt
.\Start-Windows.cmd
```

The native window requires compatible pywebview and WebView2; the browser fallback does not. Python 3.14/3.15 native library compatibility has not been verified.

## Per-user installation

Windows: double-click **Install-Windows.cmd**. The source installer copies the application to `%LOCALAPPDATA%\SOUIE\versions\1.0.0`. Open that folder and double-click `Launch-SOUIE.cmd`. It reuses an installed Python. To remove the version, start **Uninstall-Windows.cmd** from the extracted source and confirm. Earlier versions, reports, history and backups remain. No administrator rights, PATH changes or automatic dependency downloads.

Linux: use `python3 setup_local.py install` from the extracted project, then the printed launcher path; use `python3 setup_local.py uninstall` to remove the installed version. Browser mode can be started directly with `./start-linux.sh`.

## v0.6 — Framework-aware verification

**Start with the inert `examples/framework-review-lab` folder.** Scan it, then open Frameworks from the sidebar or from the overview. It includes all five supported profiles with invented configuration markers. Do not execute the fixture code or install its fictional dependencies.

| Profile | Recognition signal | Explicit configuration review |
|---|---|---|
| React | Declared React or React DOM dependency | Sensitive-looking client-environment conventions only when matching Vite or React Scripts tooling is declared; manual rendering and session review |
| Next.js | Declared Next dependency | Sensitive-looking `NEXT_PUBLIC_` literal configuration, plus manual server authorization and client-bundle review |
| Flask | Top-level import, requirements or PEP 621 project dependency | Module-level boolean assignments and keyword updates of recognized configuration properties |
| Django | Top-level import, requirements or PEP 621 project dependency | Explicit module-level boolean settings and literal allowed-host list in settings-style modules |
| Cloudflare Workers | Declared Wrangler tooling/Workers types or parsed Wrangler configuration | Credential-like plaintext literals in root/environment vars; supported JSON, JSONC and TOML formats |

The Frameworks workspace presents **recognized evidence, configuration review, observed preferences and manual verification needed**. A profile is a declaration signal, not proof of active runtime framework usage. No detected check is a security guarantee. Observed preferences do not boost the numeric score, and the manual topics never represent completed verification. Framework configuration candidates are counted separately from the 32 weighted static controls and are included in JSON/full HTML, with aggregate counts in PNG/PDF. CLI strict mode treats candidates as requiring review.

Metadata is read as part of the existing bounded scanner; no executing project scripts, installing packages, inspecting live endpoints, connecting to deployment accounts or uploading anything. Config candidates are correlated to a framework declaration's directory scope; unrelated sibling packages are not associated. Up to 160 observations and 8 recognition evidence entries per profile are retained. TOML profile parsing requires Python 3.11+ (current recommended Python 3.12). Scope limits or malformed metadata can prevent recognition. Do not interpret a missing profile as a missing framework.

Accuracy improvements: Wrangler JSONC comment handling preserves line locations, simple dotenv entries are inspected only once, API token names are recognized, and Python constructed SQL review now requires a literal SQL-shaped prefix rather than flagging unrelated execute calls. Indirect or dynamically built queries may be missed. This is a changed engine version, so history comparisons correctly withhold cross-version deltas.

The generated SOUIE monogram is bundled locally and used in the sidebar, hero, browser icon and reports. No new runtime libraries or remote assets.
See [docs/FRAMEWORK-REVIEW.md](docs/FRAMEWORK-REVIEW.md) for the methodology and framework documentation references.

## v0.5 — Analytics and motion

- Original graphite, mint and violet interface: responsive layout, event-driven pointer glow, moving hero illustration, interactive buttons and charts, light theme and a motion switch. The system reduced-motion preference is honored. No external fonts, images, animation libraries or continuous decorative animation.
- Select **Save scan summaries locally during this session** before a scan to enable automatic snapshots (off by default each launch). Or open **Analytics** and save the current snapshot explicitly. Practice scans cannot enter real project history.
- Run another scan of the same source in the same mode. Open Analytics to compare a baseline, inspect score and coverage history, finding-location hotspots, review counts, scan duration and peak Python process memory. The memory metric is a lifetime process high-water mark, not a scan-only or whole-app RAM reading.
- Baseline location comparisons require complete supported scope, matching project, engine/schema version, mode and input type. Score deltas additionally require matching per-control counts and coverage, which still do not prove identical source or semantic scope. A shifted line can appear as one newly reported and one not seen again; neither means a fix or a new vulnerability has been proved.
- In Findings, expand an item, choose a review disposition and provide a short explanation (no secrets). Annotations never change severity, coverage or score. They belong to the current scan, not subsequent scans. Full HTML/JSON exports include annotations; PNG/PDF show summary counts. Updating the snapshot stores counts only.
- History is a bounded SQLite store of up to 60 scan summaries: project label, hashed path and finding-location fingerprints, aggregate metadata and counts, not source, raw file paths, code diffs or review notes. Hashes are identifiers, not encryption or guaranteed anonymity. Windows: `%LOCALAPPDATA%\SOUIE\history\scan-history.sqlite3`; Linux: `$XDG_DATA_HOME/souie/history/scan-history.sqlite3` (default `~/.local/share/souie/history/`). Clear or remove history via the confirmation controls. Existing user-chosen report exports and repair backups are unaffected.
- For low-spec hardware, start in Quick mode and switch motion off if needed. No new Python runtime dependencies, network requests, GPU effects or online AI services were added.

## v0.4 — React/TypeScript scan recovery and diagnostics

If v0.3 showed **Incomplete scan** and very low coverage, select the same local project in v0.4 and run Standard verification. The previous line/token scanner could stop on JSX apostrophes, nested components, nested templates or ambiguous syntax; a single partial file could suppress every applicable rule across the project. v0.4 separates JSX text and code, inspects embedded expressions, accepts larger single-line scripts/JSON within existing byte limits, and tracks completed vs incomplete files per control. Open the **Scan diagnostics** panel to see the reason and file/line. A partial score is not a security certificate. Fix actual source syntax externally if needed; try a narrower project folder or Standard mode for resource limits. Unsupported grammar or mixed Vue/Svelte files may still be incomplete.

The included `examples/react-repair-lab` is an inert synthetic TSX regression fixture. Select it, inspect the findings and use the plain-text rendering suggestion only if intended. No private project code is included or required.

## Repair Studio — first walkthrough

**Use a copy of a project you own or are authorized to edit.** For initial testing, select the bundled folder `examples/repair-lab`. It contains inert source snippets; do not execute them.

1. Run verification, then open **Findings**.
2. Expand a finding and click **Open in Repair Studio**. Or open the Repair studio sidebar tab and select a mapped finding.
3. Inspect the explanation, remediation and actual affected file in the editor. Jump to the detected line.
4. Use a deterministic suggestion when available, compose compatible suggestions for the same file (maximum 12, non-overlapping), or edit manually. Only eight narrowly matched rule families offer candidate edits: app.run debug, explicit Python HTTP TLS verification, cookie flags, settings DEBUG, direct unsafe YAML loader, explicit HTTPS-agent certificate flag, exact dotenv TLS setting, and simple innerHTML assignment to textContent. The last change intentionally alters HTML rendering behavior; only use it if plain text is intended.
5. Click **Preview changes**. The exact complete diff is shown. Python and JSON drafts receive syntax checks. JS/TS/JSX receive bounded lexical/delimiter checks, not compiler validation. Before saving, SOUIE compares target match counts and warns about increased or incompletely checked rule matches in the draft.
6. Read the diff, select the explicit approval checkbox, and click **Save, back up & reverify**. The old report is invalidated, the original is backed up before the save, and SOUIE automatically runs the same static scan on the updated project.
7. In Repair Studio, the backup history includes committed v0.9 and later backups for the current scanned folder, even after restarting. Preview **Restore original**, review the full diff, then explicitly approve restoration. SOUIE refuses restoration if the current file no longer matches the saved revision, and re-scans after restoration.

**Backup privacy:** Backups contain full original file bytes, potentially including secrets. On Windows they live under `%LOCALAPPDATA%\SOUIE\repair-backups`; on Linux under the user data directory, normally `~/.local/share/souie/repair-backups`. Backup metadata contains a relative path, project location, content hashes and timestamps. No source bytes are added to exported reports. Backups are created only after explicit approval and retained on the local disk; remove them yourself when no longer necessary. Only committed v0.9 and later backups with validated metadata and checksums are automatically discoverable after restart. Older backups remain available for manual recovery. Records are bounded to the latest discovered set (100 records, 600 directory visits); a matching project and unchanged saved revision are required. Do not commit or share backups.

**Limits:** Real selected folders only; ZIPs and the synthetic demo are deliberately read-only. Editable files must be unchanged since their scan, regular non-linked UTF-8 files under 256 KiB and 6,000 lines, with uniform line endings. Edits are saved only when the entire diff fits the review budget. The tool rejects external file changes and attempts to restore over newer work. Original bytes and normal file-mode bits are preserved in backup, but special filesystem metadata/ACLs are not guaranteed to survive replacement. This is not a sandbox against malicious concurrent modification. Keep a separate version-control backup, and test repaired software before deployment.

The absence of a static pattern after re-verification is not proof that the issue or application is secure.

## v0.3 dependency inventory and advisory review

Select a project, then expand **Optional advisory snapshot** to load a trusted local OSV JSON record or array (up to 8 MiB and 5,000 records). This applies to real scans and subsequent repairs/re-scans during that desktop session. Clear it to disable matching. The built-in demo uses no snapshot. Open **Dependencies** after scanning for exact versions, unresolved entries and separate local advisory matches. Use the bundled `examples/verification-lab` with `examples/synthetic-advisories.json` to test; the package and advisory names are fictional.

This version does not download advisory data. It matches only explicit `affected[].versions` values for npm and PyPI (PyPI names normalized; versions compared exactly as given). Withdrawn records are skipped; ranges, ecosystem version ordering, unpinned requirements, indirect Python dependencies, local/aliased packages and unsupported lock types are unverified. The snapshot hash is recorded for repeatability, not as proof of official origin or freshness. A match requires review of a trusted original advisory; no match is not a clearance. The static score excludes these matches and the broad vulnerability coverage gap remains unverified.

Inventory reads npm lockfile v2/v3 and simple exact requirements pins only. Files and matches are bounded (3,000 distinct package versions, 300 displayed advisory matches; the UI table displays up to 250 results per search). Dependency names, versions and relative paths are included in HTML and JSON reports; inspect them before sharing. Package data is never uploaded and no project dependencies are installed or executed.

Reference formats: [OSV schema](https://ossf.github.io/osv-schema/), [npm package-lock specification](https://docs.npmjs.com/files/package-lock.json/).

## CLI: no desktop dependencies

Python 3.10+ is intended; see the test results for the actual authoring environment. JSON and HTML outputs use only the standard library. PNG and PDF require Pillow. From the extracted directory:

```powershell
py -3.12 -m souie verify "C:\Users\YourName\Projects\my-project" --mode quick -o report.html
py -3.12 -m souie verify "C:\Users\YourName\Downloads\project.zip" -o report.json
```

On Linux, substitute `python3 -m souie` and the appropriate local path. You can also use `python souie.pyz verify ./my-project -o report.html` (the included CLI zipapp uses the same core).

To compare with a local advisory file: `python -m souie verify ./my-project --advisories ./snapshot.json -o report.json`.

For PNG output, first install `requirements.txt`, then use `-o report.png`. Reports are generated only if requested. `--strict` returns exit code 1 if static findings, local exact advisory matches or framework configuration review candidates exist; errors return 2. No findings is not an approval.

## Linux desktop (Debian/Ubuntu/Kali-family)

For native WebView, a working graphical session and GTK/WebKitGTK are needed. For browser-mode source launch, use an existing system browser and Python 3.10+. The exact system package names may vary by distribution.

```bash
sudo apt update
sudo apt install python3-venv python3-gi python3-gi-cairo gir1.2-webkit2-4.1
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -r requirements-desktop.txt
./start-linux.sh
```

Use the CLI if native desktop dependencies are unavailable. No Kali-specific tools or administrator privileges are needed to scan source code.

## Build portable Windows and Linux distributions

Use GitHub Actions to avoid compiling on a low-end computer.

1. Put the **contents** of this project directory in the root of a Git repository. Include the hidden `.github` directory.
2. Push to your own repository. In GitHub Actions, run **SOUIE release verification and packaging**.
3. If all required jobs succeed, download the **SOUIE-Windows-native-unsigned** artifact. Extract the portable ZIP inside the artifact and launch `SOUIE.exe` next to its bundled support files. Do not move only the executable.
4. For Linux, extract the artifact and then its `.tar.gz` archive; run the SOUIE executable in its directory. Compatible GTK/WebKit system libraries may still be required.

This workflow is included as source but has **not been run on GitHub** in the authoring environment. Tag builds prepare an unpublished GitHub Release draft only after build jobs and smoke checks succeed. It also builds an unsigned Inno Setup Windows installer and a Debian source package. Windows native binaries and signed packages are not included. The Debian package is separately supplied and its extracted CLI has been verified; real OS install/uninstall and native graphical testing remain pending. No automatic update service, MSI or AppImage.

To build locally on Windows, use the same dependency file and PyInstaller instruction as the workflow:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --onedir --windowed --name SOUIE --add-data "souie/ui:souie/ui" --collect-all webview desktop_launcher.py
```

Output target: `dist/SOUIE/SOUIE.exe`. This is an unsigned portable app, not an installer. After installing Inno Setup 6 on a Windows build machine, compile `packaging/SOUIE.iss` to produce `release/SOUIE-1.0.0-Windows-Setup.exe`. See `packaging/build-windows.cmd`. Verify the resulting artifact before distribution. Do not disable system security protections to run it.

Debian package build: `python3 tools/build_zipapp.py` then `python3 packaging/build_deb.py release/SOUIE-1.0.0-linux-all.deb`. The package uses Python already installed on the system; it does not contain a native compiled executable. For other distributions use the source ZIP.

## Modes and performance

| Limit | Quick | Standard | Deep |
|---|---:|---:|---:|
| Folder inventory entry visits | 4,000 | 12,000 | 24,000 |
| Candidate files | 350 | 1,500 | 3,500 |
| Maximum bytes per file | 256 KiB | 1 MiB | 1 MiB |
| Total source byte budget | 12 MiB | 48 MiB | 96 MiB |
| Total report findings | 300 | 1,000 | 1,000 |

ZIP preflight stays bounded to 12,000 entries and 80 MiB input; Deep is not unlimited and is not a certification. Files are prioritized deterministically so important manifests and configuration are less likely to be skipped. Skipped scope remains unverified. Source is read sequentially. The session analysis cache holds at most 1,600 entries and 8 MiB of serialized results, rather than source text. On each scan the engine re-reads and hashes file contents before checking for a cache hit. Manifest checks are fresh; incomplete analyses are never cached. The UI provides cache opt-out and Clear cache. Cache contents disappear when the process exits and never affect the score or coverage. The figures are payload limits, not process RAM guarantees. Findings are paginated in the UI without removing them from the report.

Synthetic authoring-environment benchmark (300 files, median of three scans): 779.9 ms cold and 58.7 ms warm, 300 reused syntax results and identical verification evidence. Results depend on hardware and project composition; this is not a Windows laptop benchmark. Run `python tools/benchmark_scan.py` to measure locally.

## Mobile report companion

Open `mobile/report-viewer.html` in a local browser that supports local HTML file selection, then select a SOUIE JSON report. No upload, network request or installation required. Mobile browser handling of file URLs varies; no Android APK was built. The separate `mobile/ANDROID-INTEGRATION.md` supplies a complete native-app brief for your Google AI Studio workflow. A report viewer is not a full Android scanner.

## Verification methodology

See [docs/METHODOLOGY.md](docs/METHODOLOGY.md). A high score with low coverage does not establish security. In particular, SOUIE v1.0 identifies some explicit patterns in authentication and permissions configuration, but does NOT verify actual enforcement, server-side ownership, live deployment configuration, comprehensive known CVEs, functional correctness, live transport encryption or data deletion.

## Repository layout

```text
souie/                  engine, rules, CLI, report exports, desktop bridge
souie/ui/               HTML/CSS/JS desktop interface
tests/                  automated core tests and optional browser smoke test
examples/reports/       genuine synthetic engine output including PDF
docs/                   methodology, architecture and verification status
.github/workflows/      proposed CI and native packaging jobs
souie.pyz               portable CLI source zipapp (requires Python)
desktop_launcher.py     desktop entry point
```

Run tests:

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
node --check souie/ui/app.js
python tests/ui_logic_smoke.py
```

For optional browser testing, install Playwright and its Chromium browser, then run `python tests/ui_smoke.py` and `python tests/ui_analytics_smoke.py`. It tests the actual loopback transport, a real local folder scan, report rendering, search, manual export, themes and the synthetic demo. OS-level native dialog testing still requires Windows.

## Important release boundaries

The Python core, CLI, local transport, repair workflow and generated reports were exercised in the Linux authoring environment. Automated checks include a DOM test double connected to the real loopback engine, not an actual graphical browser. The graphical browser executable is unavailable here; Windows native dialog, physical desktop rendering, Inno Setup compilation and real OS package installation remain unverified. No private SYNAX or SAQVEN source was scanned. No public site, published release, native Windows executable or Android APK is included. The previous 0.9 benchmark is historical; v1.0 test results are in docs/TEST-RESULTS.txt.

See [docs/RELEASE-CHECKLIST.md](docs/RELEASE-CHECKLIST.md) and [docs/TEST-RESULTS.txt](docs/TEST-RESULTS.txt).

The desktop wrapper uses **Python + pywebview**, not Tauri. This reduces inter-process packaging complexity for the first release and gives us reusable web UI source. Rust/Tauri, live advisory synchronization and range evaluation, full language parsing/data-flow analysis and independently validated framework coverage remain future work.

MIT license is proposed for this source release. Third-party dependencies retain their own licenses. Brand/domain trademark ownership or registration has not been verified.
#   S O U I E  
 