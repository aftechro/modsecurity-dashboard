# Experimental cPanel / WHM integration

**No live cPanel server was available for validation.** The adapter has command/schema fixtures and UI tests only. Do not describe this preview as cPanel-certified or production-tested. The tested Apache/Nginx deployments use Virtualmin. cPanel integration is root-only; customer cPanel accounts and resellers are not delegated access.

| Control | Native cPanel behavior | Preview status |
| --- | --- | --- |
| Account/domain inventory | `listaccts`, UAPI `DomainInfo list_domains`, `domainuserdata` | Implemented, fixture-tested |
| Configured PHP / FPM | `php_get_vhost_versions`, `php_get_installed_versions` | Implemented; does not claim actual HTTP worker identity |
| Change PHP branch / FPM | `php_set_vhost_versions` with explicit installed version | Experimental writes; checkpoint and restore on failure |
| Per-domain Apache WAF config | Dashboard-owned EA userdata include for both SSL and standard vhosts | Experimental writes; limited WAF directives only |
| Validate / activate | `rebuildhttpdconf --preview`, preview config test, rebuild, active test, `restartsrv_httpd --graceful` | Implemented, fixtures only |
| History / revert | Hash/state checks and new recovery checkpoints | Implemented, fixtures only |
| WordPress issue selector | Separate update/editor/session/blocked/PHP checks | Implemented, read-only findings; no automatic WP ownership rewrites |
| Apache error evidence | At most 64 KiB; cookie/auth and URL query redaction | Implemented; not a full concurrent-audit viewer |
| Engine / CRS versions | Native installed EasyApache package query | Implemented read-only |
| Engine / CRS apply and downgrade | Native cPanel repositories required | Disabled pending native package transaction/rollback validation |
| Native Nginx / engine 3 changes | Connector/proxy topology differs | Disabled pending testing |
| Actual HTTP runtime probe, signed WP identity, observer installer | Requires cPanel-specific provisioning | Not yet available |
| Ban-provider controls, verified-request allow buttons, roles, encrypted recovery | Must be ported and validated for native cPanel | Not yet available; no Virtualmin fallback |

The full Virtualmin source is included separately. Unvalidated cPanel features are unavailable instead of being routed through Debian or Virtualmin commands. This is intentionally a smaller cPanel capability surface, not a claim of full parity.

## Persistent configuration

The adapter reads EA path overrides from `/etc/cpanel/ea4/paths.conf` where recognized. Defaults are the documented EA4 paths. Its only editable Apache files are:

```text
/etc/apache2/conf.d/userdata/std/2_4/<account>/<domain>/modsecurity-dashboard.conf
/etc/apache2/conf.d/userdata/ssl/2_4/<account>/<domain>/modsecurity-dashboard.conf
```

It permits comments, `SecRuleEngine On` / `DetectionOnly` and numeric `SecRuleRemoveById` directives. Those exclusions affect the whole domain. Review exact evidence first and prefer native scoped rule tools for narrower exclusions. `Off`, arbitrary `Include`, shell/Lua/rewrite directives, generated `httpd.conf` edits and direct pool edits are rejected. ModSecurity 2/3 connector differences require separate testing.

## Staging acceptance checklist

- [ ] Supported WHM/OS and `/usr/bin/python3` version recorded.
- [ ] Root authentication and native ACL enforced; anonymous, reseller and customer access denied.
- [ ] CSRF rejects missing/wrong tokens; session expiration handled.
- [ ] Inventory includes primary, addon, parked and subdomains; owners and document roots match WHM.
- [ ] MultiPHP reports inheritance and FPM correctly; explicit installed branch changes and reverts work on a disposable site.
- [ ] Both HTTP and SSL userdata includes survive cPanel rebuilds and normal EasyApache updates.
- [ ] Syntax failure restores both includes; simulated native API/reload failure leaves a visible failure status and restorable state.
- [ ] Configuration hashes reject stale saves and stale rollback.
- [ ] A benign request still works; an isolated WAF test is attributed to the actual connector/layer.
- [ ] No changes to unrelated accounts, permissions, firewall jails or generated pools.
- [ ] Log output and history access remain root-only; backups and recovery manifest retained.
- [ ] Native package upgrade compatibility assessed separately, including cached rollback packages.

Report panel/OS/EA versions, sanitized command schemas and failure details through an issue. Never include a real `wp-config.php`, session cookie or customer audit log.

## Official implementation references

- [EA4 Apache paths](https://docs.cpanel.net/ea4/apache/advanced-apache-configuration-the-paths-conf-file/)
- [Persistent per-vhost includes](https://docs.cpanel.net/ea4/apache/modify-apache-virtual-hosts-with-include-files/)
- [Apache rebuild script](https://docs.cpanel.net/whm/scripts/the-rebuildhttpdconf-script/)
- [Service restart/reload script](https://docs.cpanel.net/whm/scripts/the-restartsrv-script/)
- [WHM plugin access controls](https://api.docs.cpanel.net/guides/guide-to-whm-plugins/guide-to-whm-plugins-access-control-lists)
- [WHM appconfig registration](https://api.docs.cpanel.net/guides/guide-to-whm-plugins/guide-to-whm-plugins-appconfig-configuration-file)
- [MultiPHP from the command line](https://support.cpanel.net/hc/en-us/articles/360053282633-How-to-Manage-PHP-versions-on-the-command-line)
- [ModSecurity 2 module](https://docs.cpanel.net/ea4/apache/apache-modules/apache-module-modsecurity/)
- [cPanel ModSecurity 3 experimental support](https://docs.cpanel.net/knowledge-base/experimental-software/modsecurity-3/)
