# SOUIE framework evidence — v0.6

Framework evidence is advisory, not live security testing or release approval.

## Design

The collector observes already-read project text, reuses the Python AST, and
recognizes exact names from manifests, requirements, imports and Wrangler
configuration. Candidate records carry only fixed check labels, path/line,
review disposition and remediation guidance. They never include config literal
values, requested URLs, credentials, or project source excerpts. The collector
tracks declaring directory roots and correlates candidate paths within those
roots. This is path-based scope, not dependency or data-flow resolution.

Supported metadata includes package.json dependency maps, simple Python
requirements, PEP 621 project dependencies and Wrangler JSON, JSONC or TOML.
TOML uses stdlib tomllib when available. Framework review has a bounded observed
candidate count, evidence count and root count. Missing, dynamic, malformed,
skipped, unrelated or non-literal declarations may not be recognized.
Configuration "observed" means a literal conforms to a reviewed preference,
not that the effective runtime settings are correct. "Review" means review
candidate, not confirmed vulnerability. Manual topics are explicitly unverified.

React environment review requires declared React tooling for Vite/React Scripts
conventions. Next.js recognizes NEXT_PUBLIC_ conventions from simple dotenv
assignments. It does not inspect the compiled client bundle. Flask and Django
reviewer guidance applies only to supported simple literal settings; not
production environment, authentication enforcement, or object authorization.
Workers review recognises sensitive-looking names in ordinary vars tables;
actual values and deployed bindings are not verified. The scanner never calls
any deployment API.

The scan score still uses the 32-control catalogue. Framework candidates are
additional unscored evidence; strict CLI mode includes them in review-needed
exit status. As the scored pattern rules changed in v0.6, previous versions
are not comparable as ratings.

## Reference documentation

The following official framework documentation informs the conservative
review guidance (not bundled, fetched or executed by the app):

- Django deployment checklist: https://docs.djangoproject.com/en/6.0/howto/deployment/checklist/
- Flask configuration handling: https://flask.palletsprojects.com/en/stable/config/
- Next.js environment variables: https://nextjs.org/docs/pages/guides/environment-variables
- Cloudflare Workers environment variables: https://developers.cloudflare.com/workers/configuration/environment-variables/

All fixtures are inert, invented examples. Actual effectiveness and security
require independent testing and human review in authorized environments.
