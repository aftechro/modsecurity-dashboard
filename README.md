# ModSecurity Dashboard

A server-administrator dashboard for ModSecurity and OWASP Core Rule Set (CRS), with website tools, request evidence, WordPress troubleshooting, reviewed configuration changes and recovery history.

**Works with Virtualmin. Tested deployments run Apache on Debian 12 and Nginx on Ubuntu 24.04.** The new public installer is an adoption installer, not an engine bootstrapper. **cPanel/WHM support is experimental and needs live staging tests.** Its controls use native cPanel accounts, EasyApache paths and WHM APIs; they never fall back to Virtualmin commands.

![Virtualmin Apache dashboard using synthetic example data](docs/images/virtualmin-overview.png)

## Compatibility

| Panel / web server | Status | Integration |
| --- | --- | --- |
| Virtualmin + Apache / ModSecurity 2 | Tested deployment | Webmin module; Debian Apache layout |
| Virtualmin + Nginx / ModSecurity 3 | Tested deployment | Webmin module; managed Nginx layout |
| cPanel/WHM + EasyApache Apache | Experimental; fixture-tested only | Native root WHM plugin, MultiPHP and persistent userdata includes |
| cPanel native Nginx / ModSecurity 3 | Not validated | Detection/review only; Nginx write controls unavailable |
| Other panels / OpenLiteSpeed / Windows servers | Unsupported | No automatic fallback |

Deployment testing does **not** establish that the newly packaged installer or every OS/panel version is production-ready. Validate a fresh installation and all writes on staging first. cPanel's own ModSecurity 3 support may also be experimental.

## What the Virtualmin dashboard includes

- Bounded/paginated WAF events; separate matches and confirmed blocks; searchable website inventory.
- Website configuration, PHP/handler and permissions evidence, genuine-user observations where the signed WordPress observer is deployed.
- Issue-specific WordPress checks, reviewed repairs and change/rollback history.
- Scoped rule exclusions, manual IP pins, source-specific ban review and log storage/cleanup controls.
- Operations: protection drift, incident timeline, exclusion review, synthetic policy tests, performance/storage, maintenance queue, SSL/DNS/origin checks, role scopes and encrypted configuration recovery.
- Optional managed-release updater: signed release verification, compatibility checks, canary validation, version skip badges and rollback. It requires the managed deployment layout; it is **not** enabled automatically for arbitrary package-managed engines.

A cookie or WordPress URL alone is never proof of a genuine logged-in user. Missing observer/probe evidence is reported as unknown, not as verified.

## cPanel controls

The separate native WHM interface provides domain/account discovery, actual configured MultiPHP branch/FPM state, editable dashboard-owned Apache WAF includes, selected-issue checks, bounded error-log viewing and change/revert history. Writes default to disabled. The native package view identifies EasyApache engine/CRS packages; package apply/downgrade is deliberately unavailable until validated. See the [capability matrix and cPanel test checklist](docs/CPANEL.md).

![Experimental native WHM website tools with synthetic data](docs/images/cpanel-php.png)

## Requirements and installation

- Linux, root/sudo, systemd; **Python 3.11+** available as `/usr/bin/python3`.
- An already functioning ModSecurity engine and CRS configuration. This repository does not bundle either project or install/replace their packages.
- Virtualmin/Webmin on the documented Debian/Ubuntu layout, or a supported WHM/EasyApache environment with the experimental flag.
- Virtualmin profile: PHP CLI, Perl/WebminCore, OpenSSL, curl, iproute2, Fail2ban CLI and the Python `cryptography` package. Engine compilation tools are required only for an explicitly configured managed-source updater.
- WHM profile: native `whmapi1`, `uapi`, EA4 Apache scripts and cPanel's bundled Perl/ACL modules. A system Python 3.11+ is a separate prerequisite; do not replace cPanel's internal runtimes.
- Access to the panel over HTTPS. No new public listener or management port is created.

```bash
git clone https://github.com/aftechro/modsecurity-dashboard.git
cd modsecurity-dashboard
# Read-only preflight; does not install or reload anything:
sudo python3 scripts/install.py --panel virtualmin --server apache
# Install dashboard files, still with write actions disabled:
sudo python3 scripts/install.py --panel virtualmin --server apache --apply
```

For Nginx use `--server nginx` after preparing/adopting the [documented managed layout](docs/INSTALL.md#nginx-adoption). For cPanel:

```bash
sudo python3 scripts/install.py --panel cpanel --server apache \
  --allow-experimental-cpanel
sudo python3 scripts/install.py --panel cpanel --server apache \
  --allow-experimental-cpanel --apply
```

Complete [installation and staging validation](docs/INSTALL.md) before enabling write controls. The installer preserves existing runtime settings, generates secrets on the target, records a recovery manifest and performs no web-server restart/reload. Enabling writes is an explicit subsequent installation with `--enable-writes`; it is not evidence that the installation is safe.

## Screenshots

All published images are rendered from the actual interface code with **synthetic example.com / RFC 5737 data**. They contain no customer sites, live logs or credentials. The images demonstrate UI behavior, not live cPanel certification.

| Website inventory | Operations & health |
| --- | --- |
| ![Virtualmin website inventory](docs/images/virtualmin-websites.png) | ![Operations dashboard](docs/images/virtualmin-operations.png) |

| Managed release updates | cPanel issue-specific checks |
| --- | --- |
| ![Managed updater example](docs/images/virtualmin-updates.png) | ![Experimental cPanel checks](docs/images/cpanel-checks.png) |

## Documentation

- [Install, activate, validate and uninstall](docs/INSTALL.md)
- [cPanel/WHM capabilities and staging checklist](docs/CPANEL.md)
- [Updates and package ownership](docs/UPDATES.md)
- [Operator guide](docs/OPERATIONS.md)
- [Security and responsible reporting](SECURITY.md)
- [Contributing and tests](CONTRIBUTING.md)

## Development

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q src scripts
# Optional UI fixture tests + screenshots:
npm install --no-save playwright
npx playwright install chromium
node scripts/screenshots.cjs
```

This is an initial public **0.1.0 preview** of software extracted from working installations. It is not affiliated with or endorsed by cPanel, Webmin, Virtualmin, OWASP, Apache or Nginx. Engine/CRS projects retain their own licenses. Custom dashboard code is licensed under [MIT](LICENSE).
