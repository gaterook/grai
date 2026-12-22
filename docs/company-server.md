# Operating the GRAI sharing service

[Connection sharing](../README.md#connection-sharing) uses `https://teams.gaterook.com/grai` automatically. The sign-in page asks only for an email address and a one-time code.

For a private deployment, set `GRAI_TEAMS_SERVER` in each participating **GRAI daemon's** environment before sign-in. Use the same HTTPS origin on every device, for example `https://teams.example.org`. Custom origins cannot include credentials, a path, a query or a fragment. Plain HTTP is limited to loopback IPs for local tests. Existing sessions retain their original service until sign-out.

Run one `grai-teams` process per directory. The service stores group membership, invitations, public device keys, session token hashes and share metadata in SQLite. Metadata includes account addresses, connection names, selected tool descriptions, schemas and permission limits. Treat the database and backups as private. The operator controls identity and membership records. Participants should compare fingerprints from **Device details** through a separate trusted channel before sharing or accepting access.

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

- The example expects an HTTPS reverse proxy on the same machine. Forward `/v1/` unchanged, preserving the `Authorization` and `X-GRAI-WebRTC` headers. Disable caching, request retries and logging of bodies or authorization headers.
- **Stream `/v1/call` responses without buffering or compression.** The service flushes the encrypted WebRTC answer immediately and holds the response open while the call remains authorized. Buffering the answer prevents the peers from connecting. Forward client disconnects to the service.
- For direct HTTPS set `GRAI_TEAMS_TLS_CERT` and `GRAI_TEAMS_TLS_KEY` to the PEM certificate chain and key paths and set `GRAI_TEAMS_LISTEN` to the desired address. Plain HTTP is restricted to loopback IPs. Defaults are `127.0.0.1:8090` and `./grai-teams-data/teams.db`.
- SMTP requires a bare sender address. Port 465 uses implicit TLS. Other ports require STARTTLS. Set `GRAI_TEAMS_SMTP_HELO` to your server's fully qualified hostname if the relay requires one. For authenticated SMTP supply both `GRAI_TEAMS_SMTP_USER` and `GRAI_TEAMS_SMTP_PASSWORD` through the service manager's secret settings. Otherwise the mail relay must accept the server without authentication.
- Probe `GET /healthz` to check that the process can query its database. The hosted check is [available here](https://teams.gaterook.com/grai/healthz). Mail delivery requires a separate check.
- Allow inbound HTTPS from participating devices and outbound SMTP from the server. Restrict access to the intended network if necessary. Anyone who can reach this service can request an email code. Any signed-in user can create a group. Joining an existing group requires an invitation. Devices need outbound access to the origin and a trusted TLS certificate chain. GRAI follows no redirects.

## Direct connections and TURN

Both devices must be online. The service checks access and exchanges encrypted WebRTC signaling messages. The devices send encrypted tool calls and results over a data channel. The host executes the tools locally and retains the connection credentials.

With `GRAI_TEAMS_TURN_SECRET` unset, the service supplies no STUN or TURN servers. Current devices must be able to reach each other directly over UDP. When the daemon uses a loopback service, direct connections stay on loopback for local testing.

To enable GateRook's relay, provide its existing coturn shared secret to **grai-teams only** via `GRAI_TEAMS_TURN_SECRET` in the service manager's secret settings. It must match the relay's `use-auth-secret` configuration and contain at least 32 bytes without whitespace. Clients accept only the built-in STUN and TURN addresses at `turn.gaterook.com`. Allow devices to reach port 3478 over UDP and TCP. The authenticated `POST /v1/ice` route issues temporary credentials only to the two devices of an active grant. Credentials last at most ten minutes and expire no later than the grant or either session. ICE selects a direct or relayed path automatically.

Older clients can still use the encrypted HTTPS relay. A current caller selects that protocol if the service lacks `/v1/ice` or the host reports no WebRTC support. GRAI never retries a tool over another path after sending it. For groups without a published recipient device, the recipient selects **Request access** and the host approves the device separately.

## Sign-in and operation

Group invitations appear in **Connection sharing**. Once an admin creates an invitation, the server emails the recipient through the same SMTP relay used for sign-in. The message identifies the inviting admin and role. Group names that could turn into links are shown only in GRAI. The message links to the [GRAI setup guide](https://grai.gaterook.com/invite/) and its [quick install instructions](https://grai.gaterook.com/invite/#install). Both links are public and contain no group, account or session data. Opening a link does not accept an invitation. Recipients sign in to GRAI with the invited address and select **Join group** or **Decline**. Connection offers appear only in GRAI.

If the relay rejects an invitation, the pending membership remains available. An admin can select **Resend email** without changing the role or creating another invitation. Existing invitations are never emailed automatically on restart. Wait a minute between resend attempts. Invitation mail has its own limits of five attempts per recipient per hour, 20 per admin per minute and 100 per server per minute. The server keeps these counters in memory.

The eight-digit sign-in code lasts ten minutes and permits five attempts. Each mailbox can receive one code per minute and five per hour. The server allows 20 code requests and 100 login attempts per minute per direct peer IP, with global limits of 100 and 1,000 respectively. A reverse proxy counts as one peer.

Sessions expire after 30 days. Signing out or expiring a session revokes its device's shares. Signing in again creates a new device key. Group membership persists. Keep device clocks synchronized for call validation.

Allow at least 8 MiB for JSON request bodies at the proxy. The server caps login and code requests at 4 KiB, membership and sharing actions at 2 MiB, and encrypted relay envelopes at 8 MiB. An offer can contain up to 256 tools. The server limits open offers and grants to 10 MiB of combined catalog data per participant. The client caps responses at 16 MiB.

Allow at least 150 seconds for upstream responses. Polls wait up to 20 seconds, calls up to 125 seconds, and the client waits 130 seconds for calls. A timeout can leave a call's outcome unknown. Check the host's activity before retrying. Restarting interrupts live calls and invalidates outstanding email codes. Stop the service before copying the data directory for a backup.

## Local verification

```sh
CGO_ENABLED=0 go test ./cmd/grai-teams ./internal/teams/...
```

Tests use temporary databases and local SMTP fixtures for STARTTLS and implicit TLS. They cover code expiry, device sign-in, invitation emails, mail failures and resends, group roles, approval, revocation and TURN credential issuance. Peer tests exercise direct connections and a local TURN relay without using the hosted service.
