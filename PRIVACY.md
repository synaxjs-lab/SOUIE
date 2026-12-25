# SOUIE privacy notice — version 1.0.0

SOUIE Desktop performs bounded static checks on files you explicitly select. It does not upload those files, make external scanning requests, execute selected source, collect telemetry, create accounts, or request payment. The local interface communicates over a session-authorized loopback connection on your device. Local malware or other processes running under your account are outside its threat model.

## What stays locally
- The active report, file mappings, advisory snapshot, and repair drafts are held in process memory. The optional bounded syntax cache is also memory-only.
- "New analysis" invalidates the active report and selected path; it preserves your loaded advisory index and syntax cache for reuse. "Clear workspace" discards session-only analysis state and reloads the UI. This is application-state clearing, not guaranteed secure memory erasure.
- Scan-summary history is off by default and can be enabled explicitly. History is retained in the local user data directory. Delete records through Analytics.
- Repair backups contain full original file bytes and metadata, including the selected project's local path. They are made only for approved writes. They are not removed by clearing the workspace or uninstalling the application; remove them when you no longer need them. Keep backups private.
- Reports are saved only when you choose to export. Normal reports contain paths relative to the selected project, dependency metadata and potentially reviewer annotations. They omit literal secret values and source excerpts; this cannot guarantee all identifying information is removed.
- Aggregate JSON exports intentionally exclude project/file names, paths, timestamps, IDs, findings, dependency names and annotation text. Counts, versions and scores can still reveal project characteristics; review before sharing.

No update checker, payment integration or feedback collector is active in version 1.0.0. Separately installed libraries, your browser, OS and any hosting service have their own policies. A future website may count downloads without collecting project files; no website or analytics service is part of this release.
