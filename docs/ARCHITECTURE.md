# Architecture and report contract

- `souie.engine`: folder/ZIP inventory and bounded sequential scan. No source code execution, shell execution, network requests or ZIP extraction.
- `souie.rules`: Python AST, bounded script lexer and conservative config patterns; deterministic statuses.
- `souie.scriptlex`: bounded JSX-aware lexer, source offsets and issue/line diagnostics.
- `souie.patching`: exact-span candidate edits and in-memory rule-count comparison.
- `souie.extended`: bounded lexer and additional AST review patterns.
- `souie.frameworks`: bounded declaration recognition and separate explicit-configuration/manual review profiles.
- `souie.dependencies`: local exact dependency inventory and optional explicitly imported bounded OSV exact-version index.
- `souie.reports`: escaped standalone HTML, JSON and Pillow-generated PNG/PDF summary. Export is explicit and uses temporary files followed by local replacement.
- `souie.cli`: portable command-line front end.
- `souie.repair`: bounded finding-linked source editing; private scan digest map, explicit full-diff approval token, backup-before-replace, and conflict-checked persistent restore.
- `souie.desktop`: native system WebView with constrained user file picker, explicit manual path fallback, background scan thread, cancellation and explicit export.
- `souie.transport`: stdlib HTTP service on 127.0.0.1 and an ephemeral port, with a per-run random session token, exact Host and Origin checks, explicit method and asset allowlists, bounded JSON requests, no CORS and no arbitrary file serving. The frontend no longer depends on the injected pywebviewready event. The engine does not call external networks.
- `souie.ui`: local static frontend assets; no CDN, remote images, account or tracking.

The desktop frontend uses authenticated loopback requests to retrieve the last report kept in memory. It supports explicit, bounded local SQLite summary history via `souie.analytics`; upload is not implemented. Imported project files are read from their selected path. A new scan discards the previous in-memory report and active editor snapshot. Repair operations are separately authorized, backed up and invalidate the old report. Persistent backups remain in the local user data directory; committed v0.9 metadata is discoverable for the current real-folder scan through the restore UI. Exported reports remain at the user-chosen path.

The report schema identifier is `1.5-alpha`. It defines the following keys:

| Key | Shape |
|---|---|
| schema_version / engine_version | strings |
| project / created_at / mode / input_type | strings |
| score | 0–100 integer or null |
| coverage | 0–100 integer, separate from score |
| assessed_controls / total_controls / fully_assessed_controls | integer counts |
| score_scope | complete_supported_scope, partial_evidence or withheld |
| diagnostics | bounded entries, total count, truncation flag; entry includes path, reason, line and affected_controls |
| decision | review_needed, insufficient_evidence or limited_static_review |
| findings | array of rule_id, title, category, severity, confidence, path, line, evidence, explanation, remediation, editable_source |
| scan_id / scan_order / review_counts | Desktop scan identifier, order and review-status counts; optional per-finding review disposition and note |
| severity | map of severity to counts |
| controls | array of id, title, category, weight, scope, status, finding_count, files_checked, files_unchecked, fully_assessed, assessed_fraction, assessed_weight; implemented rules include extra metadata |
| categories | list of name, score, coverage and findings |
| dependencies | inventory_files, exact_packages, unresolved_entries, inventory_partial, unsupported_lockfiles, packages, advisory_snapshot, matches, matches_truncated, assessment, limitations |
| frameworks | Profiles, redacted recognition evidence, observations, manual review topics, counts and partial-scope status; unscored |
| languages | map of language to analyzed file count |
| stats | files_analyzed, inventory_files, bytes_read, duration_ms, peak_process_mib, scan_complete_within_scope, inventory_complete, findings_truncated, skipped |
| limitations | array of human-readable limitations |
| synthetic_demo | optional true boolean |

Reports avoid actual source values but relative paths, user-entered annotations and dependency names/versions can disclose private project metadata. The application does not provide a sandbox against concurrent malicious changes to the selected directory; scan trusted local snapshots, not a directory being modified by an untrusted process. Symlinks/reparse points and unsafe ZIPs are rejected/skipped. No live scans are planned for the alpha.

## Design direction

Original graphite/mint/violet typography, readable values, narrow navigation, local file selection and no false security certification. The frontend can be ported to Tauri later if validated and justified. The next platform should use an identical rule catalogue and fixture report contract instead of reimplementing scoring independently.

The free engine does not require an API account. Desktop setup requires open-source dependencies and a working local system WebView. Distribute bundled third-party license information with any packaged release; signing and trust-store policies still need review.

History is opt-in per session. SQLite stores at most 60 compact records with a 128 KB per-record limit; private project path and finding locations are deterministic hashes (not anonymous encryption). Summaries omit raw source, notes and paths; project name is retained. The local API only exposes summary metadata and guarded comparisons, not fingerprints. Clear uses explicit approval, does not touch source/backups/exported reports. Peak memory is process-life high-water RSS/working set, not per-scan memory.

## v0.9 extensions

The optional `stats.performance` object records integer inventory and analysis milliseconds, cache hit/miss counts and the enabled flag. It does not alter scoring. Cache entries are versioned, content-hashed completed syntax-analysis results, bounded and memory-only. The repair store discovers committed v0.9 records for the selected real folder using validated metadata, digest checks and bounded traversal.
