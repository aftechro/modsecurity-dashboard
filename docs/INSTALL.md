# Installation and recovery

## Before installing

1. Take a server snapshot and configuration backup. Test restore access and keep an SSH session open.
2. Confirm that your existing Apache/Nginx configuration passes its native configuration test and already loads the intended ModSecurity engine and CRS **once**.
3. Use a staging host first. Check Python 3.11+ as `/usr/bin/python3`; installing another Python elsewhere without changing the configured RPC invocation is insufficient.
4. Check the compatibility table in the README. This installer adopts a working WAF. It does not configure the engine, acquire a CRS vendor, tune rule ordering, provision email delivery, replace firewall rules or enable WordPress observers automatically.
5. Review the installation plan without `--apply`. The dashboard runs with root privileges inside the authenticated control panel. Do not expose its CGI scripts through a public website.

Typical Debian/Ubuntu Virtualmin dependencies (review for your distribution):

```bash
sudo apt install python3 python3-cryptography perl php-cli curl openssl iproute2 fail2ban
python3 --version
sudo apachectl configtest  # Apache profile
sudo nginx -t             # Nginx profile
```

Do not run Debian package commands on a cPanel AlmaLinux/Rocky host. Use the supported OS repository for Python and EasyApache for Apache/PHP/ModSecurity. The installer never installs packages itself.

## Virtualmin Apache

```bash
sudo python3 scripts/install.py --panel virtualmin --server apache
sudo python3 scripts/install.py --panel virtualmin --server apache --apply
```

The initial dashboard is read-only. Source goes under `/usr/local/lib/apache-waf`, common controllers under `/usr/local/lib/modsecurity-operations`, and the Webmin module under `/usr/share/webmin/modsecurity`. Data lives under `/etc/apache-waf` and `/var/lib/modsecurity-operations`; the root-only configuration is `/etc/modsecurity-operations/config.json`.

The installer creates empty dashboard-owned policy files and `/etc/apache2/conf-available/modsecurity-dashboard.conf` only when absent. **It does not enable them or load CRS again.** Before allowing configuration writes:

- Inspect the active `apachectl -t -D DUMP_INCLUDES` output. Verify the dashboard overlay's insertion order against your existing CRS configuration. Review `src/apache/manage.py`'s phase-1 exclusions and after-load global overrides. Some site layouts need separate pre- and post-CRS include positions. Do not blindly append duplicate includes.
- Integrate the dashboard-owned policy files in the proper order, test with `apachectl configtest`, then perform a separately reviewed graceful reload. Existing global mode remains authoritative. Never replace the vendor engine/CRS configuration to install a dashboard.
- The website editor can add a per-site policy include when a reviewed site change is applied. Confirm that your Virtualmin domain records and Debian-style vhost paths match the reported sites. Custom/combined vhosts require inspection first.
- Allow only your root Webmin administrator to access the ModSecurity module through Webmin's own module ACL. The installer does not grant access to users or resellers. Use Webmin's module refresh/discovery if the new module is not initially listed; no site service restart is needed to discover it.
- Confirm `/modsecurity/index.cgi` works inside the existing authenticated Webmin session. Direct anonymous access must fail.

## Nginx adoption

The Nginx production adapter uses this managed layout. The installer refuses a missing or ambiguous layout rather than inventing a rule order:

```text
/etc/aftech-waf/settings.json       # existing reviewed policy, not production sample data
/etc/aftech-waf/runtime.conf        # rendered policy
/etc/aftech-waf/custom-rules.conf
/etc/aftech-waf/wp-protections.conf
/etc/aftech-waf/manual-ip-blocks.conf
/opt/aftech-waf/crs/current/rules/   # existing CRS tree
/var/log/modsecurity/audit.jsonl    # configured JSON audit log
```

An existing compatible installation can be adopted with:

```bash
sudo python3 scripts/install.py --panel virtualmin --server nginx
sudo python3 scripts/install.py --panel virtualmin --server nginx --apply
```

For a different Nginx installation, first have an administrator adapt/review the path constants and main ModSecurity configuration. Existing settings have the schema `{"default_mode":"On|DetectionOnly","sites":{},"exclusions":[]}`. Choose the **existing** engine mode, not a generic default. `inventory.json` has `domains` and `wordpress` arrays derived from the host, never from this repository's demo fixtures. A main connector configuration must load CRS setup and policy/target exclusions before detection rules and rule-removal overrides after them. The repository does not provide a one-command fresh Nginx WAF bootstrap or certify arbitrary connector packages.

After adaptation, verify with `nginx -T`/`nginx -t`, confirm exactly one CRS load, and test a benign request and isolated synthetic blocked request. Never replay a historical audit log into a live banning jail. Keep new Fail2ban observers at the end of current logs; no jail is installed or started by this installer.

## cPanel/WHM

Read [CPANEL.md](CPANEL.md) first. Only the Apache/EasyApache profile is installable in this preview.

```bash
sudo python3 scripts/install.py --panel cpanel --server apache --allow-experimental-cpanel
sudo python3 scripts/install.py --panel cpanel --server apache --allow-experimental-cpanel --apply
```

The plugin is installed under `/usr/local/cpanel/whostmgr/docroot/cgi/modsecurity-dashboard/` and registered using `register_appconfig`. Source lives under `/usr/local/lib/modsecurity-dashboard/`; config/secrets under `/etc/modsecurity-dashboard/`; history under `/var/lib/modsecurity-dashboard/cpanel/`. Open **ModSecurity Dashboard (experimental)** in the root WHM session. The CGI enforces both native WHM ACL `all` and authenticated user `root`.

Existing Apache/PHP/CRS configuration is not changed by installation. If WHM has not refreshed its app menu, follow the cPanel appconfig documentation and separately review whether a cpsrvd reload is needed. The installer does not restart cpsrvd or the website service.

The new adapter is not yet a full substitute for native WHM ModSecurity Tools. Never edit generated `httpd.conf` or generated PHP-FPM pools. cPanel engine packages stay package-managed.

## Enable writes only after staging validation

Validate login/ACL/CSRF, domain inventory, PHP metadata, log bounds, test/reload behavior and recovery on staging. Then repeat the matching install command with `--apply --enable-writes`. For cPanel retain `--allow-experimental-cpanel`. This changes the local dashboard gate; it does not automatically apply a WAF rule, PHP change or update.

For diagnostics against a specific local interface add `--address <local-IP>` and repeat `--health-host example.com` for reviewed local origins. Do not use remote addresses. The default origin is loopback. Review the generated root-owned config and access list. No delegated access is granted automatically.

After each change: verify the website, PHP session/upload behavior and a harmless WordPress operation. Review the checkpoint status. Rollback may itself fail; a `rollback-needs-attention` result requires administrator attention. There is no promise of zero interruption on untested platforms.

## Uninstall / restore code

Each applied installation prints a manifest under `/var/backups/modsecurity-dashboard/<timestamp>/manifest.json`. Keep it root-only.

```bash
sudo python3 scripts/uninstall.py /var/backups/modsecurity-dashboard/<timestamp>/manifest.json
sudo python3 scripts/uninstall.py /var/backups/modsecurity-dashboard/<timestamp>/manifest.json --apply
```

This removes/restores only unchanged installed dashboard code and unregisters the WHM app when applicable. It retains WAF policies, bans, logs, configuration, secrets and history, and performs no web-server reload. Changed code is refused for manual review. Restore policies using reviewed dashboard checkpoints or your snapshot, not by deleting active include files. Remove Webmin module access separately. Disabling a UI is not a request to disable firewall protections.
