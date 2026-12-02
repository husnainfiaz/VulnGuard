# Architecture and verification

## Flow

```mermaid
flowchart TD
    A[Local browser] --> B[Flask routes and CSRF checks]
    B --> C{Demo or authorized lab}
    C -->|Demo| D[Synthetic fixture]
    C -->|Live| E[Scope validation and bounded Nmap inventory]
    E --> F[Safe XML parsing]
    F --> G{NVD opted in?}
    G -->|Yes| H[Versioned application CPE lookup and cache]
    G -->|No| I[Inventory only]
    H --> J[Candidate severity and remediation]
    I --> K[SQLite assessment snapshot]
    J --> K
    D --> K
    K --> L[Dashboard and PDF CSV JSON exports]
```

## Storage

| Table | Purpose |
| --- | --- |
| scans | ID, target, profile, mode, UTC creation timestamp, job status, error, JSON result |
| cache | CPE primary key, saved Unix time, JSON response subset |

Each finding is associated with an observed host, port, transport and CPE. The same CVE on separate services counts as separate candidate occurrences. A process restart marks unfinished jobs failed. History displays the latest 100 records; the database is not automatically pruned.

## Threat model

- External requests: bind to loopback, check remote address and trusted Host, no reverse proxy support.
- Cross-site requests: random CSRF token, SameSite Strict cookie, no state-changing GET routes.
- Injection: literal IPv4 address validation, fixed subprocess argument list, parameterized SQL, defused XML, Jinja autoescaping, PDF text escaping and CSV formula guards.
- Resource use: one scan thread, two limited scan profiles, Nmap timeout, capped NVD lookups and cache.
- Residual risk: local processes can access the loopback service, compromised Nmap/dependencies are outside this threat model, and target responses are untrusted. No enterprise RBAC, encrypted data store, tamper-proof audit log, or distributed scheduler.

## Verification checklist

1. Install prerequisites in a virtual environment.
2. Run `python -m pytest -q`; verify no skipped Flask tests.
3. Open localhost dashboard and run the demo; expect 4 services and 5 findings.
4. Filter Critical; expect DEMO-001 only. Export PDF, CSV, JSON.
5. Submit a public address; expect rejection and no new job.
6. Try a localhost inventory on your own machine; check observed services and lookup status.
7. Optionally enable NVD; verify that failed or missing matches are clearly marked.
8. Stop and restart app; completed history should persist.

## Future roadmap (not implemented)

- Authenticated multi-user model with explicit per-user scopes.
- Signed evidence, scan-to-scan comparison and retention policy.
- Comprehensive CPE parsing, applicability evaluation and vendor advisory integration.
- Dependency lockfile, packaging and broader test matrix.
