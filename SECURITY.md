# Security and responsible reporting

SOUIE is a local defensive static-review aid. Use it on source you own or are authorized to assess. Findings are candidates for review; a score or lack of findings does not establish exploitability, safety, compliance or release readiness.

## Supported version

Version 1.0.0 is the first intended public release. It has not undergone an independent security audit. Earlier alpha builds are superseded. There is no fixed security-support SLA.

## Report a problem privately

When the official GitHub repository is created, its owner should enable GitHub private vulnerability reporting in repository settings. Use the repository's Security tab if private reporting is available. Until then, use a verified private contact provided by the project owner. Do not post private source, credentials, unredacted reports or sensitive reproduction material in a public issue. Do not send sensitive files to an unverified contact. A public issue may describe a non-sensitive bug or feature request.

Provide the affected SOUIE version, OS, what you expected and a minimal non-sensitive test case. Review any exported material before sending it. Use the supplied synthetic labs where possible.

## Threat model and limitations

- Local engine; no external scan endpoints, remote code execution, archive extraction, or silent repair.
- The UI server is bound to loopback with per-run authorization, strict method allowlisting and request bounds. It is not suitable for exposure as a public web service or protection against malicious software running locally.
- Static evidence is bounded. Skipped, unsupported and incomplete checks remain unverified; dynamic authentication, authorization and deployed configuration need separate testing.
- All writes require explicit review and approval. Original file backups can contain sensitive content. A malicious concurrent local filesystem actor is out of scope.
- Release checksums detect corrupted or mismatched downloads but are not a signature or proof of publisher identity. Review native installers before public distribution; do not disable system protection.
