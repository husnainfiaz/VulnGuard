# Security policy

Use this application only in your own lab or on explicitly authorized systems. Do not expose it to the public Internet. It has no multi-user authentication or authorization and is not an enterprise scanning service.

## Data handling
- Keep the local SQLite database, exports and real screenshots private.
- NVD enrichment is opt-in and discloses detected application CPEs to NVD; avoid it for sensitive inventories.
- The database is stored in `instance/` with restricted file permissions; encryption at rest is not provided.
- Stop the application before deleting the `instance/` directory to remove stored assessments and cache.
- Report security issues privately to the repository maintainer rather than publishing sensitive details.

## Operational safeguards
Literal private IPv4 allowlist, permission confirmation, no caller-defined flags, no shell, fixed TCP profiles, timeouts, single worker, safe XML parsing, CSRF tokens, local-only routes, trusted host validation and output encoding. These are defense-in-depth controls, not a substitute for written authorization or network isolation.
