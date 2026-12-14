# Updates and package ownership

The working Virtualmin deployments include a managed-source updater. It scans upstream stable releases, supports skipped-version badges, verifies signed release archives, builds/tests in isolation, runs compatibility/website checks, records a rollback manifest and refreshes the UI once a successful update is confirmed.

That updater assumes an explicitly provisioned managed layout, pinned connector sources, release manifests, build dependencies and panel/server-specific configuration. The adoption installer includes its source but **does not create those manifests from guessed values**. Without `/etc/modsecurity-updates/config.json` and `/var/lib/modsecurity-maintenance/active.json`, update actions are disabled and the UI explains that the managed updater is not configured. A package-managed installation must use its package manager unless it has been deliberately converted and validated.

The configured updater may need a brief explicitly approved Nginx restart to activate a new engine. A graceful rule reload is different from replacing a loaded engine library. Never promise zero downtime for an engine activation. Keep known-good modules, rules, configuration and a server snapshot; source rollback does not undo unrelated OS package changes.

For cPanel, engine and CRS files belong to EasyApache packages. The native adapter queries installed versions of `ea-apache24-mod_security2`, `ea-modsec2-rules-owasp-crs` and recognized engine-3 connector/rule packages. It does **not** install, build, overwrite or downgrade them. Use WHM/EasyApache and cPanel-supported repositories. A future apply control needs a native package plan, compatibility verification, an exact cached rollback set and live staging tests before it can safely be enabled.

Do not schedule unattended source updates against arbitrary package-owned Apache/Nginx modules. Before normal webserver/OS updates, retain configuration backups and verify that the WAF module, connector and intended CRS files are still loaded afterward. The dashboard can report coverage drift; it does not make every upstream update compatible.
