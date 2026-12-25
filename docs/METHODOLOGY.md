# SOUIE alpha methodology

SOUIE 0.9.0-prerelease is a bounded static review aid, not a security scanner certification. It does not send requests, access outside the selected project intentionally, or run imported programs. A scan examines recognized file types and literal patterns, not entire program semantics.

## Checked rules

| ID | Rule | Weight | Review priority | Scope |
|---|---|---:|---|---|
| SEC-001 | Credential-like literal in source | 5 | high | text |
| PY-001 | Flask-style debug enabled | 2 | medium | python |
| PY-002 | TLS certificate verification disabled | 5 | high | python |
| PY-003 | Constructed SQL passed to execution | 5 | high | python |
| PY-004 | Dynamic code evaluation | 2 | medium | python |
| JS-001 | Raw HTML rendering | 2 | medium | js |
| JS-002 | Browser-persistent token storage | 2 | medium | js |
| CFG-001 | Wildcard CORS header | 1 | low | text |
| SEC-002 | Private key marker in source | 5 | high | text |
| PY-005 | JWT verification option disabled | 5 | high | python |
| PY-006 | Explicit CSRF exemption | 2 | medium | python |
| PY-007 | Pickle deserialization | 2 | medium | python |
| PY-008 | Cookie protection setting disabled | 5 | high | python |
| PY-009 | Debug setting enabled | 2 | medium | python |
| PY-010 | Wildcard allowed-host setting | 2 | medium | python |
| PY-011 | Unsafe YAML loader selection | 2 | medium | python |
| PY-012 | Legacy digest algorithm | 1 | low | python |
| PY-013 | Explicit open permission policy | 2 | medium | python |
| JS-003 | TLS rejection setting disabled | 5 | high | js |
| JS-004 | Document HTML writing | 2 | medium | js |
| JS-005 | Dynamic JavaScript evaluation | 2 | medium | js |
| JS-006 | JWT decoding without verification in this call | 2 | medium | js |
| JS-007 | Constructed SQL in script query | 5 | high | js |
| CFG-002 | Node TLS verification environment override | 5 | high | dotenv |
| DEP-001 | Dependency lockfile not found | 1 | low | node |

These are intentionally narrow checks, not formal ASVS requirements. The check set is not an ASVS compliance assessment. The bounded JavaScript/TypeScript lexer distinguishes common JSX markup text and quoted attributes from embedded code, handles multiline token sequences and nested template expressions, and ignores common comments and regex literals. It remains a lexer, not a compiler: unusual grammar, regex ambiguity, computed properties, dynamic calls, aliases, mixed Vue/Svelte and encoded data may be missed or misinterpreted. Python alias resolution handles only simple top-level imports, not scope or runtime rebinding. Python AST parsing does not mean data-flow or security proof. Severity represents potential review priority only. "Observed" describes a matched literal configuration, not confirmed exploitation. "Review" describes a candidate. No credential value is emitted. Filenames, project names, and finding locations can contain private information; inspect before sharing.

## Controls intentionally unverified

Authentication enforcement, server-side authorization, session expiry/revocation, live transport/deployment configuration, comprehensive known dependency vulnerabilities (limited separate advisory matching is supported), storage encryption/deletion, and functional behavior. Each gap carries weight 5.

## Numerical score and partial coverage

For each rule, count the files with completed supported checks (D) and the known files whose checks could not finish (M). Its assessed fraction is D/(D+M), or zero if there are no such files. Unimplemented gaps have zero assessed fraction.

- `no_match`: completed known checks, no observed flags, and full discovered scope.
- `flagged`: at least one observed matching pattern, even if other files were incomplete.
- `partial`: some completed checks with missing scope, no reported flag.
- `unverified`: no completed checks and no reported flag.

For a rule of catalogue weight W, completed evidence weight is W × assessed fraction. Coverage is the sum of these weights divided by the total catalogue weights including explicit gaps. If inventory is incomplete, coverage describes discovered scope only. The score numerator is the sum of completed evidence weights of rules with **no reported flag**. The denominator is the same clean evidence weight plus the **full catalogue weight** of every observed flagged rule. This retains a flag's penalty even if that rule had incomplete files. At least three controls with completed checks are needed. Unknown inventory or truncated findings withhold the score. Known skipped scope produces a clearly labelled partial score. No score certifies security, and a high score with little coverage is not a release approval.

Diagnostics contain relative file names, reason codes and line numbers for limits/parser issues, not source excerpts. The list is bounded to 200 entries, with total count and truncation marker. A parser limitation is not itself a security issue. Unsupported extensions and intentionally excluded directories are not counted as checked.

The original synthetic demo reports 88/100 with 63% weighted coverage, 24/32 controls with completed evidence and three flags. Scores from different rule versions or different scan coverage are not directly comparable.

Dependency inventory and local exact-version advisory matches are outside the static score; broad dependency vulnerability coverage remains unverified.

## Next verification work

Add full parser and data-flow support for JavaScript/TypeScript, deeper framework-aware rule context, advisory range interpretation and trusted refresh, calibrated fixture benchmarks, evidence review workflows, and independently reviewed security/privacy design. Validate cross-platform scores against the same fixtures prior to Android integration. The current stable JSON keys are documented in ARCHITECTURE.md; breaking changes require a schema version update.

## Repair and re-verification

Repair Studio is separate from the read-only scanner. Only an explicit reviewed exact diff may modify an editable local folder file. A re-scan reports the new static evidence and unverified controls; it does not establish that a patch correctly preserves semantics or actually resolves a vulnerability. No imported code is executed. Eight reviewable exact-span repair families are supported; ambiguous, contextual and unsupported findings require manual editing. The draft review compares reported rule counts before and after in memory and warns about increases. JS/TS lexical checks are not compiler validation, and no project code or tests are executed.

## History and reviewer annotations

A current scan can be compared to a saved summary for the same local project path, engine/schema version, input type and mode only when both scans have complete supported static evidence. Deltas count matching rule/path/line fingerprints, not distinct vulnerabilities. A location can move or disappear after source edits without proving remediation. A score delta requires matching coverage and per-control scoped counts, not identical source or validated semantic coverage. Reviewer dispositions are independent annotations: they never alter findings, scanner score or severity. The score is not a percentage guarantee of security.

Framework profile results are independent of the static score. An observed literal preference does not establish effective deployment. Review candidates and unverified manual topics must not be mistaken for confirmed vulnerabilities or passed controls. The profile engine consumes bounded local metadata and explicit syntax only. Configuration scope is approximate; monorepo nesting and runtime overrides may affect interpretation.
