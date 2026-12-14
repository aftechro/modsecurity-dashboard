# Operator guide

Start with the configured server/panel and inspect evidence before changing policy. The Virtualmin interface groups website tools into related sections; the experimental WHM interface exposes only its validated native capabilities.

1. **Overview / Websites:** Select the exact site. Confirm owner, configured PHP version, handler and protection mode. A configured handler is not proof of the identity serving an HTTP request; use a request probe where supported.
2. **Attacks / request evidence:** A rule match is not automatically a confirmed block. Correlate transaction ID, HTTP status, WAF interruption and the action the user attempted. Signed observer evidence is required before labeling a request as a verified logged-in WordPress user.
3. **Issue checks:** Choose the actual symptom. Update, editor, session/upload and PHP checks should differ. Review failed, passed, unknown and informational findings. Avoid blanket `FS_METHOD=direct`, recursive ownership changes or broad WAF disablement.
4. **Reviewed changes:** Read the proposed scope, reason, hashes, test/reload behavior and recovery plan. Apply one change at a time and verify the site afterward. A failed operation may need manual recovery even when rollback was attempted.
5. **History:** Restore only a checkpoint matching the current state. An intervening edit is grounds to refuse automatic rollback. Check for newly introduced symptoms before trying another fix.
6. **Log storage:** Event cleanup and IP-ban rules are separate data. Keep pins and ban-provider state when deleting indexed history. Do not truncate arbitrary live logs, delete vendor rules or replay old log entries into a banning jail.
7. **Operations:** Review protection drift, incident correlations, stale exclusions, synthetic cases, storage/PHP worker pressure, IP sources, maintenance queue and SSL/DNS evidence. These are findings, not authorization for unattended repairs.
8. **Roles and recovery:** Grant the least necessary Webmin role/site scope. Store recovery passphrases outside the server. An encrypted archive is only useful if a restore has been tested. cPanel delegated roles and encrypted recovery are not yet available in the new native adapter.
9. **Updates:** Check package ownership first. Follow [UPDATES.md](UPDATES.md). Skipping a version hides its badge; it does not install or validate another release.

WordPress code editors, dashboard plugin/theme updates and signed identity observation are separate controls. Keeping the built-in PHP editor disabled does not necessarily block Elementor. Never report that ModSecurity caused a failure without correlated WAF evidence.
