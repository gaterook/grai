# Operating a GRAI company server

**Endpoint sharing** defaults to `https://teams.gaterook.com/grai`. To use a private server, enter its HTTPS origin on the sign-in page. All participating GRAI installations must use the same server address.

Run one `grai-teams` process per directory. The server stores company membership, invitations, public device keys, session token hashes and share metadata in SQLite. Metadata includes account addresses, connection names, selected tool descriptions, schemas and permission limits. Treat the database and backups as private.

The host runs tools with its local connections. The server relays encrypted calls and replies in memory while both devices are online. Users should compare the device fingerprints in **Endpoint sharing** through a separate trusted channel before granting access. The server operator controls identity and membership records.

## Example deployment

These example addresses are placeholders. Build from the repository root with the Go version in `go.mod`. Run under a dedicated service account with a private, persistent data directory.

```sh
CGO_ENABLED=0 go build -o grai-teams ./cmd/grai-teams
export GRAI_TEAMS_HOME=/var/lib/grai-teams
export GRAI_TEAMS_LISTEN=127.0.0.1:8090
export GRAI_TEAMS_SMTP_ADDR=smtp.example.org:587
export GRAI_TEAMS_SMTP_FROM=grai@example.org
./grai-teams
```

- The example expects an HTTPS reverse proxy on the same machine. Publish the service at the root of a dedicated origin such as `https://teams.example.org`. Forward `/v1/` unchanged, including the Authorization header. Disable caching, request retries and logging of bodies or authorization headers.
- For direct HTTPS set `GRAI_TEAMS_TLS_CERT` and `GRAI_TEAMS_TLS_KEY` to the PEM certificate chain and key paths and set `GRAI_TEAMS_LISTEN` to the desired address. Plain HTTP is restricted to loopback IPs. Defaults are `127.0.0.1:8090` and `./grai-teams-data/teams.db`.
- SMTP requires a bare sender address. Port 465 uses implicit TLS. Other ports require STARTTLS. Set `GRAI_TEAMS_SMTP_HELO` to your server's fully qualified hostname if the relay requires one. For authenticated SMTP supply both `GRAI_TEAMS_SMTP_USER` and `GRAI_TEAMS_SMTP_PASSWORD` through the service manager's secret settings. Otherwise the mail relay must accept the server without authentication.
- Probe `GET /healthz` to check that the process can query its database. The hosted check is [available here](https://teams.gaterook.com/grai/healthz). Mail delivery requires a separate check.
- Allow inbound HTTPS from participating devices and outbound SMTP from the server. Restrict access to the intended network if necessary. Anyone who can reach this server can request an email code. Any signed-in user can create a separate company. Joining an existing company requires an invitation. Devices need outbound access to the origin and a trusted TLS certificate chain. GRAI follows no redirects.

## Sign-in and operation

In GRAI's **Endpoint sharing** page enter the server origin and email address. Only the eight-digit sign-in code arrives by email. Company invitations and endpoint offers wait in the UI. A code lasts ten minutes and permits five attempts. Each mailbox can receive one code per minute and five per hour. The server allows 20 code requests and 100 login attempts per minute per direct peer IP, with global limits of 100 and 1,000 respectively. A reverse proxy counts as one peer.

Sessions expire after 30 days. Signing out or expiring a session revokes its device's shares. Signing in again creates a new device key. Company membership persists. Keep device clocks synchronized for call validation.

Allow at least 8 MiB for JSON request bodies at the proxy. The server caps login and code requests at 4 KiB, membership and sharing actions at 2 MiB, and encrypted relay envelopes at 8 MiB. An offer can contain up to 256 tools. The server limits open offers and grants to 10 MiB of combined catalog data per participant. The client caps responses at 16 MiB.

Allow at least 150 seconds for upstream responses. Polls wait up to 20 seconds, calls up to 125 seconds, and the client waits 130 seconds for calls. A timeout can leave a call's outcome unknown. Check the host's activity before retrying. Restarting interrupts live calls and invalidates outstanding email codes. Stop the service before copying the data directory for a backup.

## Local verification

```sh
CGO_ENABLED=0 go test ./cmd/grai-teams ./internal/teams/...
```

The server tests use temporary databases and local SMTP fixtures for STARTTLS and implicit TLS. They exercise code expiry, device sign-in, company roles, approval and revocation without sending external email.
