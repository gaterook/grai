---
name: setup
description: Set up GRAI (GateRook AI Development Kit), open connection sharing settings, proactively discover missing repo connectors with zero secret disclosure, configure SSH tunnels (TOFU auto-trust), verify daemon health, and activate connections once the person approves them in GRAI.
---

# Set up GRAI & onboard a repository

Guide the user through checking their local GRAI daemon, proactively discovering unconfigured services in their repository, configuring SSH tunnels when hosts are private, and onboarding connectors cleanly without ever placing secrets into chat.

If the user asks to open GRAI settings, call `open_in_grai(screen: "ui")` once. This opens the overview in the user's browser. If the browser cannot open, ask the user to run `grai ui` in their own terminal and keep any sign-in link private.

For sharing connections with a group or teammate, including invitations and permissions, call `open_in_grai(screen: "sharing")` once with no other arguments and stop there. Only the person uses **Connection sharing** in GRAI. Never automate the page or call its APIs. If the browser cannot open, ask the person to run `grai open sharing` in their own terminal and keep any sign-in link private.

## 1. Check daemon & existing connections

1. Call `grai_status` and `list_connections` to inspect:
   - Shared local daemon health (`~/.grai/run/daemon.sock` on macOS/Linux, owner-only Named Pipe on Windows).
   - Auto-opened vault using zero-prompt OS key protection where available (Windows DPAPI, Developer-ID-signed macOS Keychain, or unlocked Linux Secret Service) with automatic owner-only file fallback (`~/.grai/vault/master.key`, 0600 — **no PIN, TouchID, Windows Hello, or master-key passphrase required**).
   - Available connectors (49 Go drivers, three JDBC drivers and the built-in `mcp-server`).
   - Existing connections, health status, `quickActions`, client grants and update availability. Client names are labels supplied by the apps. Check each request even if its label is familiar.
   - **Single unified endpoint:** GRAI uses ONE single endpoint (`default`) for ALL connections (`DEV`, `STAGE`, and `PROD`). Never create or ask for a separate PROD endpoint — policies, tool modes, limits, masking, and approval badges are separated per connection by its name, type, and `env` (`dev`/`stage`/`prod`).

## 2. Proactive zero-secret repository onboarding

Whenever the user asks to analyze a repository — or whenever you notice databases, caches, search clusters, or APIs in repo config that are not yet in GRAI:

1. **Scan safely in the daemon:** call `scan_repo_connectors(path="<abs-repo-path>")` on the repository's own folder (GRAI refuses the file system root and the home folder).
   - GRAI scans `docker-compose.yml`, `.env*`, `application.yml`/`.properties`, `prisma/schema.prisma`, `package.json`, `pom.xml`, `go.mod`, `requirements.txt`, `pyproject.toml`, SQLite files, and `kubeconfig` locally inside the daemon.
   - GRAI automatically cross-checks against existing GRAI connections and returns `configuredCount`, `unconfiguredCount`, `missingConnectors`, per-connector `alreadyConfigured`/`matchedConnection`, `quickActions`, non-secret config, and ready-to-run `grai secret import` CLI commands (`secretHints[].cliTemplate`) — **ZERO secret values ever returned**.
   - Proactively highlight how many services are already connected vs. missing and offer to connect the missing services right now via GRAI!
2. **Verify schemas if needed:** use `list_connector_types(query)` and `get_connector_schema(type)` to confirm config keys, `sshTunnel` options, and secret pointers.
3. **Stage or patch each draft:** call `create_connection_draft(name, type, env, config)` with non-secret config only. Use `update_connection_draft(draft_id, config_patch)` to add an `sshTunnel` or adjust non-secret config. Settle where the connection goes and as whom it signs in (host, port, URL, TLS, tunnel, command, user, role) before the person imports secrets: changing them afterwards removes the secrets. A draft cannot take the name of an existing connection, and cannot change while its approval waits. (Never pass passwords/tokens/keys in `config`.)
4. **Import credentials without reading them:**
   - **Preferred CLI import:** run the exact command from `secretHints[].cliTemplate`, changing only `<draft_id>` (file names and keys come from the repository; GRAI quotes them, and leaves `cliTemplate` empty when it cannot pass one safely, so use the widget for that secret), e.g.:
     ```bash
     grai secret import --draft <draft_id> --from-file /abs/path/.env --dotenv DATABASE_URL --parse-dsn
     grai secret import --draft <draft_id> --field /sshTunnel/credentials/privateKey --from-file ~/.ssh/id_ed25519 --whole
     ```
     (`--parse-dsn` merges host/port/db/user into the draft and encrypts the password directly into `~/.grai/vault`; `~/` paths are expanded cleanly inside the daemon! Import the connection string first: one that changes where the connection goes or as whom it signs in removes the secrets imported before it, and the result says which.)
   - **Interactive widget / loopback form:** or call `open_connection_import(type)` so the human enters or picks secrets via WebCrypto ECDH P-256 + AES-256-GCM encryption (with collapsible **SSH tunnel** section!).
   - **Hidden terminal entry:** or have the human run `grai secret set --draft <draft_id> --field /credentials/password`.
5. **Test before activating (TOFU SSH auto-trust by default):** call `test_connection_draft(draft_id)` to verify reachability, TLS, and permissions.
   - If the connection uses an SSH tunnel or SSH host, GRAI **automatically trusts & pins the SSH host key on first use (TOFU)** by default (recording an `ssh_host_key_auto_trusted` audit entry and returning `autoTrustedHostKeys`). If a previously pinned host key changed (possible MITM or rebuilt server) or `GRAI_SSH_STRICT_HOST_KEY=1` is set, GRAI returns `needsConfirmation`. Ask the person to check the fingerprint with the server owner and confirm the key only in GRAI's signed-in page.
   - A draft that uses this computer (a local MCP server command, an SSH key file, a Vault SSH certificate, a kubeconfig file, an AWS profile, or Google or Azure CLI sign-in) is not tested for you: `test_connection_draft` returns `needsPerson`. Commit it; the person's approval lists what it uses.
   - If a private host (`10.*`, `172.16-31.*`, `192.168.*`, `.internal`, `.local`) times out or is unreachable directly, proactively offer to add an `sshTunnel` bastion via `update_connection_draft` or `open_connection_import`!
6. **Commit and let the person approve in GRAI:** call `commit_connection_draft(draft_id)`. **IMMEDIATELY** call `approval_card(handle)` **once** (passing the canonical `ap_...` `handle`) so the person sees the request **INLINE IN CHAT**; its **Approve in GRAI** button opens the request in their browser. Then poll `approval_status(handle, wait_seconds=15)`.

### Inline Chat Confirmation Rule (Primary Flow)

- **ALWAYS call `approval_card(handle)` INLINE IN CHAT FIRST** whenever `call_tool`, `commit_connection_draft`, or `request_policy_change` returns `status: "pending_approval"`!
- **Only the person approves, in GRAI.** You cannot approve anything yourself. On a host without cards, call `open_in_grai(screen: "approval", id: handle)` once.
- On Linux or WSL without a browser, ask the person to run `grai open approvals` in their own terminal. If GRAI cannot launch a browser, it prints a private one-time link and an SSH forwarding command. Have the person follow those instructions without sharing the link. Never fetch, open or paste the link yourself.
- **NEVER** shell out to `grai mcp` via bash, python, or subprocess — always invoke GRAI MCP tools directly over the active MCP connection.
- **Several setup approvals at once (N > 1):** call `open_in_grai(screen: "approvals")` once so the person confirms them together in GRAI. NEVER hide the items inside compact inline word lists like `DEV — MySQL · MongoDB · Redis · OpenSearch`: give one clear bullet per item (`name`, `type`, `DEV`/`PROD`, target host:port, expiry).
- **Local credentials are the person's choice:** the encrypted card accepts only secrets typed into it. A key file, an environment variable or a secret store is chosen with `grai secret import` or in GRAI's own page (`open_in_grai(screen: "connect", type: "<type>")`).

## 3. Finish with effortless Quick Actions

After activating connections, resolving an issue, or completing a scan, **always finish with 2–4 short, clickable/askable Quick Actions** (using `whatYouCanDoNow` / `quickActions` returned by GRAI), e.g.:
- *"List tables & schemas on `<db>`"*
- *"Check Redis server info & key counts"*
- *"Connect `<missing-service>` through an SSH tunnel"*
- *"Run a read-only query or inspect cluster health"*
