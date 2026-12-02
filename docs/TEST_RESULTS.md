# Build verification

- Core pytest suite: 24 passed.
- Flask integration module: 1 skipped module (Flask unavailable in build environment; contains 2 tests).
- Real Nmap and live NVD: not exercised; Nmap absent and outbound package installation unavailable.
- PDF: generated from synthetic data and rendered as two pages; visually checked for clipping and layout.
- Source syntax checked with compileall; Jinja templates rendered using fixtures independently of Flask.

The supplied GitHub Actions workflow installs dependencies and runs both core and web tests. A local smoke test is required before relying on live operation.
