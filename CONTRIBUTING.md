# Contributing

This is a public preview extracted from tested Virtualmin deployments. Keep production-specific state out of the repository. Use example.com, example.net and RFC 5737/3849 addresses for fixtures. Never submit credentials, real customer requests or private panel data.

Run the portable command/schema tests with `python3 -m unittest discover -s tests -v`. On Windows they stub only `fcntl` for fixtures; locking itself must be validated on Linux. Compile-check code with `python3 -m compileall -q src scripts`. The original Linux backend tests are in `src/apache/test_*.py` and `src/nginx/test_*.py`; run them on a Linux test host with their documented system dependencies, never against live sites.

Optional interface fixtures use Playwright: install `playwright`, install its Chromium browser, then run `node scripts/screenshots.cjs`. `CHROMIUM_EXECUTABLE` may point to a local Chrome binary. Screenshots are generated from mock responses, and the harness fails on page JavaScript errors. It never authenticates to production panels or invokes their APIs.

For cPanel changes, include sanitized WHM/UAPI response fixtures, OS/WHM/EA versions and command failure/rollback tests. Complete the live checklist in docs/CPANEL.md before changing the support status. Preserve native package ownership and generated configuration. Do not add a generic shell execution API or cross-panel fallbacks.

Keep pull requests focused and describe behavior, evidence, validation and remaining limitations. Screenshot changes should use synthetic data. Report security issues through SECURITY.md, not a public exploit report.
