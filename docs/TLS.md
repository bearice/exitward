# Native TLS between exitward-agent and exitward-server

TLS is optional. Without the settings below the server serves plain HTTP on
`listen_addr` and agents use `http://` exactly as before; no existing field
changed meaning and no new field is required.

When enabled, the server runs a **second** listener (`tls.listen_addr`) that
serves the same API over HTTPS. The plain listener keeps running, so a reverse
proxy in front of the Console (for example nginx → `http://…:8440`) is not
affected, and agents can be moved to `https://` one at a time.

Go's default TLS key exchange is left alone (`CurvePreferences` is never set),
so TLS 1.3 connections between exitward binaries negotiate the post-quantum
hybrid `X25519MLKEM768` (tested in `internal/tlsutil`).

## Server

```yaml
listen_addr: "127.0.0.1:8440"        # plain HTTP, unchanged (Console / reverse proxy)
tls:
  listen_addr: "192.0.2.10:8443"     # empty or absent = no HTTPS listener
  cert_file: "/var/lib/acme/exitward.example.net/fullchain.pem"
  key_file: "/var/lib/acme/exitward.example.net/key.pem"
  reload_check_sec: 10               # optional, default 10
```

| Field | Meaning |
|---|---|
| `tls.listen_addr` | `host:port` of the HTTPS listener. Setting it enables TLS. |
| `tls.cert_file` | PEM certificate chain, leaf first (ACME `fullchain.pem`). |
| `tls.key_file` | PEM private key for the certificate (PKCS#8, PKCS#1 or SEC 1). |
| `tls.reload_check_sec` | How often the files are checked for changes and failed reloads are retried. |

`cert_file`/`key_file` without `tls.listen_addr` is a configuration error (so
TLS cannot be "half configured" by accident). If you no longer need plain HTTP
off-host, bind `listen_addr` to loopback.

### Startup

The pair is loaded before the server starts listening. A missing, unreadable,
unparsable or mismatched pair stops the server with an error; it never falls
back to plain HTTP. An *expired* (or not yet valid) certificate is logged as a
warning but served (agents will refuse it until it is renewed; the plain
listener keeps working).

### Rotation (external ACME client)

Exitward has no ACME client. Let lego, certbot, NixOS `security.acme`, or any
other tool renew the files; exitward picks them up by itself:

* Every `reload_check_sec` (and at most that often on new handshakes) both
  files are `stat`ed, following symlinks. A changed inode, size or mtime, or
  a symlink that now points elsewhere, triggers a re-read. Files are also
  re-read every 5 minutes regardless.
* A changed, valid pair is installed once its files are unchanged for one
  more check (about `reload_check_sec` later), so a file that is still being
  written is never served. New TLS handshakes then use the new pair.
  Established connections are not interrupted. **No restart or reload hook
  is needed.**
* In-place rewrites (NixOS `security.acme` copies `fullchain.pem` and then
  `key.pem` over the existing files with `cp -p`), replacement by rename
  (lego's own output), per-file symlink swaps (certbot `live/`) and directory
  symlink swaps (Kubernetes secret volumes) all work.
* If the new files are not a valid matching pair (for example the
  certificate was rewritten but the key not yet), are unreadable or missing,
  or the new certificate is already expired, the **last good pair keeps
  serving**. A new certificate that is *not yet valid* (server clock behind,
  or a mis-issued `NotBefore`) is also held back and installed automatically
  once the clock reaches its `NotBefore`, without another file change. The server logs
  `tls certificate reload failed; keeping last good certificate` (repeated at
  most every 5 minutes while the error is unchanged) and retries every
  `reload_check_sec`. When the files become valid it logs
  `tls certificate files are valid again` / `tls certificate reloaded`.
* When less than a sixth of the certificate's lifetime remains (15 days of a
  90-day certificate; ACME clients renew at about a third) the server logs
  `tls certificate expires soon; check the ACME client` every 6 hours.

### File permissions

The server only needs to **read** both files. Keep the key readable by the
exitward user and nobody else, for example owner `acme`, group `exitward`,
mode `0640` for `key.pem` (`0644` is fine for `fullchain.pem`), and the
containing directory `0750` with the same group. The server never writes
these files. Do not put the key in the Nix store.

### NixOS `security.acme` example

```nix
{ config, ... }:
{
  security.acme.certs."exitward.example.net" = {
    dnsProvider = "cloudflare";            # DNS-01: no inbound port 80 needed
    environmentFile = config.age.secrets.cloudflare-acme.path;
    group = "exitward";                    # key.pem becomes 0640 root/acme:exitward
    # No reloadServices / postRun: exitward re-reads the files itself.
    # Depending on the nixpkgs release, the first activation may install a
    # short-lived self-signed placeholder; exitward serves it until the real
    # certificate lands and then switches on its own.
  };

  # Start exitward after the certificate unit ran, so the files exist.
  # (Current nixpkgs has no acme-finished-<cert>.target; ordering on a
  # missing unit is silently ignored, and exitward would exit and restart
  # until the files appear.)
  systemd.services.exitward-server = {
    wants = [ "acme-exitward.example.net.service" ];
    after = [ "acme-exitward.example.net.service" ];
  };

  # Server config (rendered to YAML by your module):
  #   tls.listen_addr = "192.0.2.10:8443";
  #   tls.cert_file   = "/var/lib/acme/exitward.example.net/fullchain.pem";
  #   tls.key_file    = "/var/lib/acme/exitward.example.net/key.pem";
}
```

If the service runs with `DynamicUser` or a restricted `ReadOnlyPaths`, make
sure `/var/lib/acme/<name>` stays readable for it. A wildcard certificate that
is already issued for nginx (`*.apps.example.net`) can be reused the same way
by adding the exitward user to that certificate's group.

## Agent

```yaml
server_url: "https://exitward.example.net:8443"
server_tls:                 # optional
  ca_file: ""               # PEM bundle; replaces the system roots when set
  server_name: ""           # name to verify when server_url uses an IP address
```

| Field | Meaning |
|---|---|
| `server_url` | `http://` (unchanged) or `https://`. |
| `server_tls.ca_file` | Trust only these CA certificates for the server (private CA). Without it the system roots are used. Re-read when it changes (checked at most every 10 s), so a rotated CA bundle needs no restart; a broken new bundle keeps the previous one and marks the `server_tls` health adapter degraded. |
| `server_tls.server_name` | Verify the certificate for this DNS name (and send it as SNI) instead of the host in `server_url`. Lets the agent connect by IP address without depending on DNS. |

Security properties:

* Certificates are always verified (chain and hostname). There is no option
  to skip verification.
* An `https://` server_url never falls back to `http://`. `server_tls` with
  an `http://` server_url is rejected at startup.
* Redirects are never followed by any agent-to-server call (ingest, policy
  sync, alert-control sync), and the shared client refuses any request whose
  scheme or host differs from `server_url`, so the bearer token cannot be sent
  over plain HTTP or to another host.
* The agent's `/etc/ssl` system roots must be present for public (ACME) certificates.

### Health

With an `https://` server_url the agent reports a `server_tls` adapter in its
health (visible in gateway health, the Console, MCP `get_gateway_health`):

* `counters.cert_not_after_unix` — expiry of the server certificate from the
  last verified handshake. The agent closes its idle pooled connections once
  the last handshake is an hour old, so it re-handshakes about hourly (one
  extra handshake per hour, no interrupted requests) and learns a renewed
  certificate long before any warning threshold.
* `degraded` with a reason when less than a sixth of that certificate's
  lifetime remains (ACME renewal on the server is failing), or when
  `server_tls.ca_file` could not be reloaded. Like other adapters this raises
  an agent-health alert after the usual delay.

An agent that cannot complete the handshake at all (expired or untrusted
certificate) cannot deliver health, so the server reports it through the
existing missing-heartbeat path.

## Moving an agent to TLS

1. Enable `tls` on the server next to the existing plain listener and
   restart it once. Check the log for `tls certificate loaded` and
   `exitward-server https listener starting`, and test with
   `curl -sS https://<name>:8443/api/v1/health` (unauthenticated; returns
   `{"status":"ok",…}`).
2. Switch one agent's `server_url` to `https://…` (plus `server_tls` if
   needed) and restart it. Confirm its heartbeat and the `server_tls` adapter
   in gateway health.
3. Repeat for the remaining agents. Rollback for an agent is restoring its
   `http://` server_url; the plain listener is still there.
4. Optionally restrict the plain `listen_addr` to loopback (or firewall it)
   once every agent uses TLS.
