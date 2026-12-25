# Navidrome with LDAP

Use `ghcr.io/ruckus-dj/navidrome-ldap:v0.66.0-ldap.1` rather than the upstream image.
Based on [the original LDAP proposal](https://github.com/navidrome/navidrome/pull/590)
and [joestump/navidrome-ldap](https://github.com/joestump/navidrome-ldap).

## Upgrade from 0.64.x

1. Make a consistent SQLite backup and keep the old image digest. To roll back, stop
   the new server and restore both the database and image together.
2. Switch clients using fork-specific app passwords to **Legacy/password** with the
   directory password. Clients that only support salt+token cannot use LDAP credentials.
3. Keep the existing LDAP configuration. The migration preserves LDAP identities,
   library access and the old app-password table, but no longer reads its credentials.
   Protect old databases and backups as sensitive data.

## Sign-in

Web and Subsonic password logins verify credentials with a live LDAP bind. The
first successful directory login provisions a Navidrome account without a separate
web registration. Reserve different usernames for local and directory accounts.
Directory passwords are not stored in Navidrome.
Local password changes, player API keys and salt+token logins are not supported
for LDAP accounts. Upstream plugin sign-in is a separate, optional login mechanism.

Use HTTPS, certificate-validated LDAPS, and exclude credentials, query strings and
tokens from access logs. `p=enc:...` is only hex encoding. Each legacy request
checks the password again; update stale clients to avoid directory lockouts.

## Configuration

Set these options under `[LDAP]` in the TOML configuration or use their uppercase
names prefixed with `ND_LDAP_` (for example `ND_LDAP_SEARCHFILTER`).

| Option | Example or default | Purpose |
|---|---|---|
| Host | `ldaps://directory.example.org:636` | Empty disables LDAP. |
| BindDN | `uid=music,ou=services,dc=example,dc=org` | Search account DN. |
| BindPassword | | Search account password. Supply via a secret. |
| Base | `dc=example,dc=org` | Search base. |
| SearchFilter | `(&(objectClass=inetOrgPerson)(uid=%s))` | Must select one permitted account. `%s` is the escaped username. |
| Name / Mail | `cn` / `mail` | Directory attributes for display name and email. |
| AdminGroup | `cn=music-admins,ou=groups,dc=example,dc=org` | Group DN for `memberOf` checks. |
| AdminFilter | `(&(uid=%s)(memberOf=cn=admins,dc=example,dc=org))` | Alternative predicate. `AdminGroup` takes precedence. |
| LivenessSchedule | `15m` | Optional periodic directory and admin reconciliation. Empty disables it. |
| DisabledFilter | `(loginShell=/sbin/nologin)` | Optional filter identifying disabled users. |
| PoolSize | `4` | Reusable service-account connections. User binds use separate sockets. |
| MaxConcurrent | `16` | Maximum concurrent LDAP logins. |
| Timeout | `10s` | Request timeout, including queueing. |
| IdleTimeout / MaxLifetime | `15m` / `1h` | Service connection retirement limits. |

With an admin policy, successful directory lookups determine administrator status.
Review library assignments separately after demotion. Existing explicit library
access is not automatically removed.
