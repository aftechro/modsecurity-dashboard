# Security policy

This dashboard executes privileged administrative operations. Install it only inside the authenticated HTTPS control panel. Do not expose the CGI files as a public virtual host or grant shared-hosting users access to the management backend. Keep configuration, tokens, state and backups root-owned and non-world-readable.

The public repository includes no server credentials, private keys, live runtime state, customer logs or customer-identifying screenshots. Published screenshots and test fixtures use synthetic domains and documentation addresses. Do not attach real `wp-config.php`, cookies, authorization headers, private key material, databases or audit bodies to an issue. Error logs may still contain sensitive application data after basic redaction.

Initial installations are read-only. Native cPanel writes are experimental and require explicit opt-in after staging validation. A passing fixture test is not a security certification. No unsupported action is routed through another panel's backend.

Report a suspected vulnerability privately to the repository owner using GitHub private vulnerability reporting if enabled. If unavailable, open a minimal issue requesting a private reporting channel without exploit details or sensitive data. Maintainers should enable private vulnerability reporting before soliciting confidential reports. No response-time or maintenance guarantee is implied by this preview.

The custom code uses role checks, CSRF, bounded reads, argument-vector subprocesses, checkpoints and configuration tests, but a root administrator can modify local audit/history storage. It is not an immutable external audit service. Keep independent backups and monitoring.

Third-party ModSecurity, CRS, control panels and operating systems have their own security policies and support lifecycles. Obtain updates from their authoritative sources.
