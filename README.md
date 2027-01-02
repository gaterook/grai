# GRAI — GateRook AI Development Kit

GRAI is a local MCP gateway connecting **53 connector types** (49 downloadable Go drivers, three JDBC drivers and the built-in Go `mcp-server`) and **71 compatible service cards** (124 total) to **Codex**, **Claude Desktop**, **Claude Code**, **Antigravity**, and **Grok Build** (formerly Cursor) across **macOS**, **Linux**, and **Windows** (`amd64` and `arm64`).

## Key Capabilities

- **Zero credentials in chat:** Secrets are imported directly by the local daemon from local files (`--dotenv`, `--properties`, `--yaml`, `--json`, `--pgpass`, `--whole`, `--parse-dsn`), environment variables, secret stores (`vault://`, `aws-sm://`, `gcp-sm://`, `azure-kv://`), or submitted via browser WebCrypto (`ECDH P-256 + HKDF-SHA256 + AES-256-GCM`).
- **Zero-prompt OS-protected master key (no PIN, TouchID, Windows Hello, or root):** On supported platforms, GRAI stores its 256-bit vault master key automatically in the OS keystore without interactive prompts or elevation — **Windows DPAPI** (`CRYPTPROTECT_UI_FORBIDDEN` + owner-only NTFS DACL), **Developer-ID-signed macOS Keychain** (`Security.framework` with user interaction disabled), or an **unlocked Linux Freedesktop Secret Service** (`org.freedesktop.secrets` over pure-Go D-Bus, never invoking `Unlock()`). When no OS keystore is available on initial creation (for example, headless Linux, SSH, containers, or unsigned local development builds), GRAI falls back to a hardened owner-only `~/.grai/vault/master.key` (`0600`, `O_NOFOLLOW`, owner UID check on Unix; owner-only NTFS DACL on Windows). Only the person approves, in GRAI's own page (a card in the chat can decline a request or open it in GRAI), with exact action previews, `ActionInspector` hidden/confusable Unicode detection, canonical SHA-256 digest verification (`digestPrefix >= 8`), live pre-execution re-verification, and a tamper-evident hash-chained SQLite audit log.
- **Single unified endpoint:** One `default` endpoint serves all `DEV`, `STAGE`, and `PROD` connections together — no separate endpoints to create or switch between. Policies, tool modes, row/timeout limits, secret/PII masking, and approval badges are separated cleanly per connection (`name`, connector `type`, and `env`).
- **Single shared local daemon:** Multiple MCP hosts (Codex + Claude Desktop + Claude Code + Antigravity + Grok Build, formerly Cursor) multiplex cleanly onto one lightweight daemon (`~/.grai/run/daemon.sock` on macOS/Linux; owner-only Named Pipe on Windows). Go workers start on demand. Only DuckDB, H2 and Microsoft Access start the shared JVM host. Idle workers shut down automatically.
- **Self-updates.** An installed release updates itself while nobody uses it. It installs only releases with GRAI's signature and goes back if the new one does not start. See [Updates](#updates) and [how GRAI verifies releases](docs/release-verification.md).

## Quick Install

Starting with 0.7.3, the installers and `grai update` verify the [GRAI signature](docs/release-verification.md) on `checksums.txt`, then check the CLI archive against its SHA-256 digest. If your current CLI reports that it has no release key, run the new installer below to verify this upgrade. With a package-enabled release, the CLI is ready immediately after installation. A background process downloads the connector archives and their shared dependencies into `~/.grai/packages/archives`. The CLI pins the SHA-256 hashes. The first explicit use unpacks just the required files under `~/.grai/packages/active`. The connection form can request a selected package while you fill in the fields. Compatible cards share downloads.

**Only DuckDB, H2 and Microsoft Access need Java.** GRAI checks for a compatible Java 25+ at prefetch and before starting each JDBC worker. If it finds one, it skips the Java download. If that installation disappears, the next worker start uses another compatible installation or restores Java from the cache. With neither available, GRAI downloads a verified [Azul Zulu JRE 25](https://www.azul.com/downloads/). It installs the private copy under `~/.grai/runtime/jre` when a JDBC driver first needs it. On Windows ARM64, DuckDB uses an x64 JVM under emulation. GRAI keeps its private x64 runtime in `~/.grai/runtime/jre-x64` alongside any ARM64 Java installation. System Java and `JAVA_HOME` are unchanged. After a JDBC worker starts, `grai status --json` reports its `javaPath` and `javaMajor`. If the last compatible Java is removed before a private JRE is cached, the next JDBC start needs access to the configured Java download source. Older releases without package support still use the synchronous runtime installer.

For on-demand downloads, pass `--no-runtime` on macOS/Linux or `-NoRuntime` on Windows, or set `GRAI_SKIP_RUNTIME=1`. These skip installation-time downloads. Older releases require a separate runtime installation in this mode. Set `GRAI_HOME` for a custom location and use the same value on subsequent runs.

```sh
grai packages status                       # Check archives and activated files
grai packages prefetch                     # Finish all downloads before going offline
grai packages prefetch postgres --background
grai packages prepare sqlite               # Activate SQL and its dependencies
```

The installer prints the path to a background log under `$GRAI_HOME/packages`. A failed transfer can be retried at first use or with `grai packages prefetch`. The built-in MCP client requires no driver download.

### macOS & Linux

The shell installer requires OpenSSL and curl or wget.

```bash
curl -fsSL https://raw.githubusercontent.com/gaterook/grai/main/scripts/install.sh | sh
```

To install a specific release with the current installer, use the version flag.

```bash
curl -fsSL https://raw.githubusercontent.com/gaterook/grai/main/scripts/install.sh | sh -s -- --version v0.7.7
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/gaterook/grai/main/scripts/install.ps1 | iex
```

### Manual Download (GitHub Releases)

Choose the CLI archive or Claude Desktop `.mcpb` bundle for your operating system and CPU from [GRAI v0.7.7](https://github.com/gaterook/grai/releases/tag/v0.7.7). [Verify the signature and checksum](docs/release-verification.md#manual-verification) before opening the download. The CLI downloads individual connector packages as needed. Run `grai packages prefetch` before working offline.

**Upgrading from 0.6.0?** Update every installed copy of GRAI and keep the same OS account and GRAI home. The first writable start upgrades the vault. Read the [upgrade and recovery notes](internal/vault/UPGRADE.md) before switching versions.

## Quick Start

Run `grai ui` to open local settings in your browser. The overview shows which services your AI apps can use through the single `default` endpoint. You can also ask a connected assistant to “Open GRAI settings.” It calls `open_in_grai({"screen":"ui"})` and GRAI signs your browser in without sharing the sign-in link with the assistant. The existing `grai open console` command opens the same page.

On macOS, a compatible GateRook workspace can open this console from **GRAI** in the sidebar. GRAI checks the desktop app and its helper before signing in the isolated view. For local development builds, review the helper path in the GRAI dialog and enter the six digits shown in your GateRook window within one minute. Cancel if you did not open the console yourself or do not recognize the build. If your GateRook version supports it, GRAI asks only once for each build path. Any program that can change or start a build there then has full access to GRAI. To take the access back, run `grai clients forget-gaterook`. It also ends the GRAI sessions of these builds, and GRAI asks for the code again. The console uses its own session. Signing in does not grant the agent access to any service.

Start with **Add connection**. Choose a connector, configure it, test the connection and confirm access on `default`. The catalog runs locally. You can also paste a supported database URL or an HTTP MCP configuration. Enter credentials only in the local form.

On the map, select a service or app to inspect its access. Each service has its own on/off switch, also available under **Connections**. Turning one off preserves its configuration and leaves other services unchanged. **Tools and rules** opens the tool modes for a service. **Read only** blocks changes across all services and **Access** pauses or resumes calls without clearing your rules. You can always reopen the page from the terminal with `grai ui`.

**AI apps** lets you review local setup and manage grants. A new grant appears after the app first connects. The 30-day charts count tool calls and recorded payload sizes. Older calls without size measurements still count toward calls.

**Activity** separates agent calls from setup changes. Search with `decision:denied tool:sql_* env:prod`, choose a time range or select a bar to zoom. **Events** lists individual audit records, including separate approval phases. **Traces** groups related records. Expand a row to inspect details. CSV and JSON exports contain only filtered metadata. Saved views stay in this browser on the current local origin.

Open **Activity → Connection logs** or run `grai logs --limit 5` after **Load databases** or **Test connection**. The daemon holds the last 100 explicit checks in memory until it stops. Entries show the operation, duration and outcome. SQL checks can include database and SSH addresses and ports, SSL mode and the MySQL public key retrieval setting. The log excludes usernames, passwords, keys, database names and raw server replies. It stays out of audit exports and MCP responses.

For MySQL over SSH, enter the database address as seen from the SSH server. Use `127.0.0.1` only if MySQL listens there on that machine. Fill in the MySQL and SSH credentials before clicking **Load databases**. If loading names fails, the diagnostic distinguishes SSH setup, MySQL sign-in and database discovery.

On loopback or through SSH, MySQL **Auto** uses TLS when the server offers it, including with self-signed certificates. If the server offers no TLS, Auto can connect without database TLS when **Allow public key retrieval** is on (the default). SSH protects the hop to the SSH server.

Direct remote connections require TLS. In DEV, choosing **Auto** accepts self-signed certificates without checking the server identity. Use this only on a trusted network. Direct STAGE and PROD connections in Auto verify the certificate and host name. To require verification on any route, choose **Verify the CA and host name** or supply a custom CA in Auto. A failed TLS handshake or rejected login never triggers a plaintext retry.

### 1. Connect your AI client

```bash
# Codex (local plugin marketplace with skills, or --mode toml for ~/.codex/config.toml)
grai clients connect codex
grai clients connect codex --mode toml

# Claude Desktop (build a .mcpb for this platform, or use --config-json)
grai clients connect claude-desktop
grai clients connect claude-desktop --config-json

# Claude Code (local plugin marketplace)
grai clients connect claude-code

# Antigravity (merges ~/.gemini/config/mcp_config.json preserving existing servers)
grai clients connect antigravity

# Grok Build, formerly Cursor (merges ~/.cursor/mcp.json preserving existing servers)
grai clients connect cursor
```

An older Antigravity may have only `~/.gemini/antigravity/mcp_config.json`. GRAI uses that file as long as the newer one does not exist. Restart Antigravity afterwards.

If Codex already has a custom `[mcp_servers.grai]` table, review it before using `grai clients connect codex --mode toml --replace`. This replaces the table and its subtables with GRAI's managed settings.

With a new Claude Desktop bundle, **Install CLI** is checked by default. On the first enabled launch, GRAI copies the bundled command to `~/.local/bin/grai` on macOS and Linux or `%LOCALAPPDATA%\grai\bin\grai.exe` on Windows. If needed it adds that directory to the current user's PATH through the Zsh, Bash or sh profile or Windows user environment. Open a new terminal and run `grai version`. The connector download runs in the background.

Clear **Install CLI** before launch to use only the extension. GRAI also skips installation when the setting is absent or the command already exists. It never overwrites a separate installation. Unchecking the option leaves existing files intact. To request a fresh install after removing the CLI, launch the extension once with the option off and then enable it again.

### 2. Ultra-Easy AI Repo Onboarding

Simply ask Codex or Claude:

> "Analyze this repository and add the needed connectors to GRAI."

GRAI handles onboarding without ever exposing secrets to the model:
1. The AI calls `scan_repo_connectors(path)` — the daemon safely scans `docker-compose.yml`, `.env*`, `application.yml`/`.properties`, Prisma, `go.mod`, `package.json`, `pom.xml`, `requirements.txt`, SQLite files, and `kubeconfig`, returning **zero secret values** plus ready-to-run `grai secret import` commands.
2. The AI stages non-secret config via `create_connection_draft`, runs `grai secret import --draft <id> --from-file <abs-path> --dotenv DATABASE_URL --parse-dsn` (or opens `open_connection_import` for encrypted WebCrypto entry), verifies connectivity via `test_connection_draft`, and calls `commit_connection_draft`. A connection string that changes where the connection goes or as whom it signs in removes the secrets imported before it.
3. Choose **Approve in GRAI** on the chat card. In the signed-in page, check the exact target, action and secret sources before approving. You can also decline from the card. For local credentials, choose the source in GRAI or use `grai secret import` without sending secret values to the chat.

For **SQLite, DuckDB and Microsoft Access**, the app can suggest an existing local database file for your approval. Use `connection.file` for SQLite and `file` for DuckDB or Access. Only you can add or remove DuckDB data folders (`dataFolders`) in GRAI's page. Choose a separate folder containing just the data the queries should read.

GRAI checks paths again when using saved connections. Keep databases and data folders outside GRAI's home, credential stores, key directories, browser profiles and startup folders. Use a full local path. If GRAI refuses a network path, protected location or hard link, put a copy of the database in a dedicated local folder and select the copy.

### 3. Find and call connector tools

GRAI lists eligible connector tools directly until there are more than **40 distinct tool names** or their definitions exceed **100 KiB (102,400 bytes)**. The budget counts UTF-8 names, titles, descriptions and canonical JSON input schemas. In larger catalogs, `tools/list` keeps the gateway tools and up to ten frequently called connector tools from the last 30 days within the same budget. A tool with conflicting schemas across connections stays available through search.

- Use `find_tools({"query":"search error logs"})` to search across enabled connections. The search ranks names, titles, connection names and types, descriptions and arguments. Add `connection` to narrow the search or browse a connection without a query.
- Search returns eight matches by default. Set `limit` up to 20 and pass `nextOffset` as `offset` for the next page. Previews include up to three schemas and 600 characters per description.
- Request full definitions with `find_tools({"names":["sql_query"],"connection":"shop-db"})`. Up to ten distinct names are accepted. An explicit lookup can return a single schema larger than the automatic budget.
- Use `call_read_tool` for immediate reads and `call_tool` for other calls with the returned `connectionName`, `toolName` and arguments. Listed tools also accept direct calls. The same connection policies and approval checks apply to both paths.

Discovery uses locally reviewed definitions and never contacts upstream servers. Older external MCP connections gain searchable descriptions and schemas during their next successful connection test or health check if the live definitions still match their reviewed hashes.

## Connection sharing

Open **Settings → Connection sharing**, run `grai open sharing` or ask your assistant to open sharing settings. Sign in with your email and the eight-digit code. GRAI handles the server and network settings automatically.

1. Select **Create group** to become its first admin. If someone invited you, sign in with the invited email and select **Join group**.
2. As an admin, select **Invite member** and choose a role. **Clients** can use connections shared with them. **Hosts** can also share their own connections. **Admins** can do both, manage members and revoke access across the group. GRAI emails the invitee and shows the invitation in **Connection sharing**. An admin can use **Resend email** on a pending invitation, including one created before email notifications were available.
3. Once someone joins, select **Share connections**. Choose connections and recipients, adjust **Tool permissions** and the maximum duration, then select **Review access**. Compare device fingerprints through a trusted channel before confirming. Each connection goes only to the selected members. By default the host approves each call. Production connections never allow **Bypass**.
4. As a recipient, check the host's fingerprint and select **Accept**. If you see **Request access**, the host must approve this device first. Your local **Approval** setting asks you before forwarding each call. Under **Details → Tool permissions**, choose **Off** to block a tool or **Forward** to skip your local prompt. Host rules always apply.

Your assistant can use `list_shared_tools` and `call_shared_tool`. Keep GRAI running on the host. Calls and replies are encrypted between devices and travel directly (P2P) or through GateRook's TURN relay when available. After a call, the connection row shows the last observed route on this device. Older versions may use the encrypted HTTPS relay. Connection settings and credentials stay on the host. The [sharing service](docs/company-server.md) stores membership, access rules and selected tool schemas.

The host can pause or resume access. Open **Details** to revoke it. **Manage** changes a member's role or removes them. Changing a connection target or tool definition requires a new offer. Signing out revokes that device's shares.

## macOS permissions

macOS normally counts a program as a part of the app that started it and gives it the permissions of that app. GRAI's daemon answers for itself instead. Whether Codex, Claude, Antigravity, Grok Build or a terminal started it, the daemon, its connectors and its MCP servers get none of the permissions that you gave that app. When one of them needs something that macOS protects, macOS asks you about **grai**.

| What GRAI needs | What you see | Where to change it in **System Settings → Privacy & Security** |
| --- | --- | --- |
| A server, or a device that shares connections, in your local network | “Allow “grai” to find devices on local networks?” Until you allow it, connections to that network fail with `no route to host`. Then test the connection again. | **Local Network** |
| A file in Documents, Desktop or Downloads, or on a removable or network volume | A question for each of these places | **Files & Folders** |
| Control of another app, such as Notes, for an MCP server | A question for each app | **Automation** |
| The screen, the mouse or the keyboard for an MCP server | A notice that leads to System Settings, where you switch on `grai` | **Screen & System Audio Recording** and **Accessibility**, which macOS 27 calls **Device Control and Data Access** |

**A permission of `grai` covers everything that GRAI runs**, for every AI app that uses it. Allow only what all of your MCP servers may have.

- Claude Desktop's extension has its own copy of GRAI. macOS can ask about that copy separately and list `grai` twice. From GRAI 0.7.7 on, the extension normally starts the installed GRAI instead. See [Update by hand](#update-by-hand).
- MCP servers cannot use the camera or the microphone, and cannot read Calendar, Contacts, Reminders or Photos directly. macOS refuses that to the signed release without a question. A server can still control these apps if you allow it under **Automation**.
- GRAI 0.7.3 and earlier have the permissions of the app that started them. After the update macOS can ask you about things that this app was allowed to do.

## Updates

GRAI updates itself when it was installed from a signed release. It waits until it is idle: no call or shared call runs, no request waits for you, no connection is being prepared, and nobody used GRAI for 10 minutes or its page for 30. An app that only refreshes its list of connections and tools does not count. Your AI apps stay connected. What they ask during the restart, which takes a few seconds, waits or fails with a message that nothing ran.

**Settings → Updates** and `grai status` show the version and what happened last. **Activity** has an entry for each automatic update. Turn it off in Settings or with `grai update --automatic off` in your terminal. AI apps cannot change this. `GRAI_NO_AUTO_UPDATE=1` in the environment of GRAI turns off automatic updates and the checks for them.

If an update cannot be installed, GRAI keeps the current version and waits longer after each try, from an hour up to a week. If the new version does not start, or stops several times in its first minutes, GRAI goes back to the previous one and does not try that version again by itself. It does not go back if the new version has already converted GRAI's data. `grai status` then says so. Install a later release with `grai update --apply`.

GRAI leaves the update to you in these cases, and says why:

- It is a development build, or it runs from Claude Desktop's extension or another place than the recorded installation.
- You cannot replace its executable, for example because it belongs to an administrator or a package manager.
- `GRAI_UPDATE_URL`, `GRAI_REPO` or `GRAI_BASE_URL` is set, or GRAI was installed from a mirror.
- You went back to an earlier version on purpose. The next `grai update --apply` ends this.
- Claude Desktop's extension has the same version as the installed GRAI, and it is older than 0.7.7 or you use Windows. Its copy would no longer start GRAI after the update, and only you can update it.
- GRAI's records need your review.

An automatic update does not run the programs of Codex and Claude Code. Their plugins use the installed CLI and work with the new version. Run `grai clients refresh` to give them the plugin files of the new version too.

### Update by hand

Run `grai update --check` to check for a newer release and `grai update --apply` to install it. Read any notices after installation. If refreshing a client or restarting the daemon fails, the new CLI is already installed. Check `grai status` and retry client setup with `grai clients refresh`.

- **Codex and Claude Code** plugins use the installed CLI's absolute path. Restart the app after updating and follow any printed instructions if it still runs an older copy. To print client commands without running them, use `grai clients refresh --no-cli`. This still updates GRAI's plugin files and managed configuration entries.
- **Claude Desktop's extension** on macOS starts the installed GRAI from version 0.7.7 on, if that one is signed by GateRook. After you updated the extension once, it may stay behind. Version 0.7.7 of the extension uses its own copy while it is newer than the installed GRAI, so update GRAI first. A later version of the extension also starts an older installed GRAI, from 0.7.7 on, which then updates itself. An older extension, and any extension on Windows, runs its own copy. To update the extension, open the rebuilt `$GRAI_HOME/clients/claude-desktop/grai.mcpb` and confirm the update in Claude Desktop. If the bundle is missing or you use a custom output path, rebuild it with `grai clients connect claude-desktop` and your original options.
- **Custom setups** may still point to a different executable. Check custom configuration files and any hand-edited server entries separately.

GRAI records the installed CLI in `$GRAI_HOME/run/installed.json`. A client with an older copy can still connect to a running newer daemon. Copies that support the record refuse to start an older daemon while the recorded installation can be verified. This guards against an accidental rollback. Any program that can write to GRAI's home can change the record. Claude Desktop's extension therefore starts the recorded CLI only if macOS confirms that GateRook signed it and it reports the recorded version. Otherwise it uses its own copy.

For an intentional rollback, run `grai update --apply --version vX.Y.Z --allow-downgrade` with the exact version you want. The `--force` option allows reinstalling the same version. It cannot authorize a downgrade. **Check vault compatibility first.** A binary rollback leaves the upgraded database and keyring in place. Older releases that only understand vault format 1 cannot open format 2. From the first release with automatic updates on, GRAI refuses a database that a later release has converted and changes nothing in it.

The first writable start upgrades the vault. Keep the same OS account and GRAI home path. On macOS Keychain and Linux Secret Service the new key is tied to the resolved home path. If the upgrade stops partway through, unlock the original keystore and restart the updated GRAI at the original path. See [Vault upgrade and recovery](internal/vault/UPGRADE.md).

Use HTTPS for release and Java mirrors (`GRAI_BASE_URL`, `GRAI_JAVA_BASE_URL`) and custom update feeds (`grai update --url`). Plain HTTP is allowed only on loopback. To choose another GitHub repository, set `GRAI_REPO` to `OWNER/NAME`. See [release verification](docs/release-verification.md) for the current trust model and manual checks.

GRAI and its installers read the newest version from [`grai.gaterook.com/update/manifest.json`](https://grai.gaterook.com/update/manifest.json). They ask GitHub's API only if this file is missing or damaged, or if you run `grai update` and the file names nothing newer. The file names a version and nothing else counts: GRAI downloads the release from its GitHub repository and checks its signature. The request contains GRAI's version and no data about you. With `GRAI_REPO`, `GRAI_BASE_URL` or `--url` GRAI does not ask the site.

## Uninstall

Run **one** of the following commands with the same `GRAI_HOME` as the installation (default `~/.grai`). Both commands automatically stop GRAI and disconnect its MCP bridges. You can leave Codex, Claude, Antigravity and Grok Build open. Finish any active tool calls before uninstalling.

| Command | What happens |
| --- | --- |
| `grai uninstall` | Stops the daemon and removes the invoked executable, the private Java runtime, connector JARs, managed archives and staged client packages. Keeps connections, encrypted secrets, the vault key, audit history and plugin data for a reinstall. |
| `grai uninstall --purge` | Also permanently deletes the local database, audit history, plugin data and vault, including its master key. **There is no additional confirmation.** |

After a normal uninstall, reinstall with the same home and reconnect each client, for example with `grai clients connect codex`.

**Before purging**, check whether backups depend on the same master key. Removing it from macOS Keychain or Linux Secret Service makes those backups unreadable. If GRAI cannot access the keystore, it keeps the vault and database so you can retry from a session with access.

Both commands remove matching GRAI entries from the default Codex, Antigravity, Grok Build and Claude Desktop configuration files. GRAI uses the Codex and Claude Code CLIs to unregister its dedicated local plugin marketplaces when available. Review any manual cleanup notices. Remove extensions installed from a `.mcpb` in Claude Desktop itself and check any custom `--config` or `--output` locations separately.

System Java, shared `PATH` entries, external secret sources and unrelated files in `GRAI_HOME` are preserved. On Windows the executable is renamed and a PowerShell helper deletes it after the command exits.

If you previously installed GRAI 0.5 or earlier, review `~/.local/share/grai`, `~/.local/state/grai` and the standalone `grai-install` skill separately. Neither command removes these older installations.

## CLI Reference

```bash
grai status [--json]            # Daemon, vault, Go workers, JVM host, connections and updates
grai doctor [--json]            # Permissions, vault, audit chain, Java 25+, module checks
grai stop                       # Gracefully stop the shared local daemon
grai scan [path] [--json]       # Zero-disclosure repository connector scanner
grai ui [--no-browser]          # Open the local settings overview
grai open [console|connect|approvals|sharing] [--no-browser]

grai connections list|show|draft|test|health|enable|disable|delete
grai secret import --draft <id> [--field /credentials/password] --from-file <abs-path> [--dotenv KEY|--properties KEY|--yaml PATH|--json PTR|--pgpass SPEC|--whole] [--parse-dsn] [--apply]
grai secret set --draft <id> --field /credentials/password

grai tools list|find|mode
grai approvals list|show|approve|reject
grai activity [--limit 50] [--verify-chain]
grai logs [--limit 1-100] [--json]  # Recent connection checks in this daemon session
grai clients list|revoke <id>
grai clients connect <codex|claude-desktop|claude-code|antigravity|cursor>
grai clients refresh [--no-cli] [--json]
grai clients forget-gaterook    # Sign out GateRook development builds and ask for the code again
grai update [--check|--apply] [--version vX.Y.Z] [--url <manifest-or-release-url>] [--force] [--allow-downgrade]
grai update --automatic on|off  # Let GRAI update itself, only in your terminal
grai uninstall                  # Remove GRAI and keep local data for reinstall
grai uninstall --purge          # Also permanently delete local data and the vault key
grai version [--json]
```

### Which actions need the signed-in page?

| Command | What happens |
| --- | --- |
| `grai approvals list`, `show`, `grai activity` | You see the same view as the AI app. For a preview containing private backend data, open the page for the full action and its digest. |
| `grai approvals approve <id>` | Opens the request and exits 1. Only you can approve in GRAI. Neither `--yes` nor `--digest` approves it. |
| `grai approvals reject <id>` | Declines the request immediately. |
| `grai secret import … --apply` | Imports into the draft, requests approval to save it and opens the request. Exit 0 means the import succeeded. Saving still needs your approval. |
| `grai tools mode …` | Restrictions take effect immediately. A request for more access opens for review. |
| `grai connections test <id>` | Tests a connection or draft, including a draft that uses local credentials. GRAI can pin an SSH host key on first use. With `--trust`, GRAI refuses to confirm a key, opens the editor for a saved connection and exits 1. Check the fingerprint with the server owner before confirming in GRAI. |
| `grai connections enable <name>` | Opens the connection and exits 1. Turn it back on in the page. |
| `grai connections disable <name>` | Disables the connection immediately. |
| `grai connections delete <name>` | Disables the connection and opens the delete dialog. Exit 0 means the connection is disabled. It stays saved until you confirm deletion in GRAI. |

If the page did not open, run `grai open approvals` or `grai ui` in your own terminal. On Linux, including WSL, if the daemon cannot launch a browser, GRAI prints a one-time sign-in link valid for two minutes. For a remote host, first use the printed `ssh -L <port>:127.0.0.1:<port> <host>` command on the computer with the browser. Keep both port numbers identical, then open the link there. **Keep it out of chat, logs and shared terminals.** On Linux even `--no-browser` tries the browser before offering the link. On macOS and Windows it prints only a plain page address for a browser already signed in.

## Security Model

- **Approval boundary.** Terminal agents can ask for review and decline requests. Only GRAI's signed-in page accepts approval. This prevents an agent from approving through CLI or MCP commands. It cannot stop programs running under your OS account, including agents with browser control or access to a sign-in link.
- **App names are labels.** An app supplies its own name. Check the action and target even when you recognize the label. Revoking a label blocks its grants on the affected endpoint. A program can use another name. Over MCP an app can revoke only its own label on its own endpoint. Restore access in GRAI's console.
- **Browser access.** GRAI listens on loopback and checks the host and exact port. Requests for page data need a session and a CSRF token. On macOS and Linux GRAI checks the local user where possible. If the system cannot identify the peer, GRAI allows the connection and warns in `grai status` and `grai doctor`.
- **macOS permissions.** The daemon and everything that it starts get none of the permissions of the app that started GRAI. If macOS does not allow that separation, the daemon does not start. See [macOS permissions](#macos-permissions).
- **Vault and storage.** GRAI binds each encrypted secret to its connection or draft, field and version. It checks saved connections, endpoint settings, tool policies, grants and draft contents against authenticated records before using them.
- **Response protection:** 6-stage `Masker` (per-call `Taint` + process-wide `SecretFingerprints` + secret rules + entropy + PII + `‹masked›`) and `ResultLimiter`.
- **External MCP rug-pull protection:** Canonical definition hash and `_meta.ui` pinning verified before every external MCP call; drift automatically resets the tool to `APPROVAL` and logs an audited setup change.
- **Audit integrity.** Run `grai activity --verify-chain` to check the audit history. GRAI authenticates new entries and tracks the latest database state in a separate record. On Windows and in file mode that record stays in the GRAI home, so restoring both files together can go undetected.
- **Reviewing changes.** If `grai status` reports an integrity problem, open the console with `grai open`. Under **Integrity**, compare the affected records with a trusted copy before accepting any changes. GRAI asks for another review if the records change in the meantime. A vault identity mismatch requires recovery of the original vault.

## Building from Source

Build on the target platform with Go 1.27.5 or later, JDK 25 and Maven 3.9+. The build enables CGO for the macOS Keychain and for [permissions of its own](#macos-permissions) when Clang is available. Without CGO a macOS build has the permissions of the app that starts it, and `grai doctor` says so. The other platforms use a CGO-free CLI. All Go connector workers build with `CGO_ENABLED=0`. DuckDB runs in the Java host with its engine bundled in the JDBC module.

```bash
bash scripts/build.sh
```

On Apple silicon, `GRAI_TARGET_ARCH=amd64 bash scripts/build.sh` builds the Intel macOS release. Intel macOS builds also need Git, CMake and Xcode command line tools. The upstream JDBC archive omits the Intel library, so the build compiles that library from the [pinned DuckDB Java source](scripts/duckdb-intel.sh).

The build creates a CLI archive containing just `grai` or `grai.exe` with a separate `checksums.txt` in `dist/cli/`. Each build leaves only its own archive there, so a build for another architecture replaces the previous one. The second artifact, `dist/grai.mcpb`, contains the same executable and a Claude Desktop manifest. GitHub Actions saves both formats and the matching connector archives for each platform. Use `grai clients connect` to create Codex and Claude Code integrations locally.

The [default distribution](docs/go-connector-matrix.md) packages 457 tools across 49 Go connector types in 23 archives. The 12 tools for DuckDB, H2 and Microsoft Access use three JDBC archives and a shared Java host. Only those three connector modules are compiled by Maven for distribution. The CLI embeds the catalog and hashes. Keep the matching `dist/packages/grai-runtime-*.gz` files with the release. A plain `go build` skips release packaging and is intended for source development.

Run `dist/grai` directly to use the verified archives in the adjacent `dist/packages` directory. An installer configuration, `GRAI_BASE_URL` or `GRAI_REPO` selects a remote source instead. Mirrors must use HTTPS or loopback HTTP. Set `GRAI_JAVA_BASE_URL` for a private mirror of the pinned JRE. Only unpackaged development builds honor `GRAI_RUNTIME_DIR`.

The running daemon serves the UI embedded in its executable. When testing a rebuild with the same version, use a separate `GRAI_HOME` or let active calls finish and run `./dist/grai stop` followed by `./dist/grai ui` to load the new page.

The daemon reads two optional operator settings at startup. HTTP access requires an environment allowlist in addition to the connection's own base URLs. For example, `GRAI_HTTP_ALLOWED_BASE_URLS='{"dev":["https://api.example.test/v1"]}'` grants that prefix only in dev. Production requires HTTPS. SSH shell commands, file writes, Docker actions and service restarts outside runbooks are disabled by default. An operator can set `GRAI_SSH_EXEC_ENVS=dev,stage` to permit those actions in selected environments, subject to connection restrictions, endpoint limits and approvals.

Builds, work folders and caches stay in the ignored folders `dist/`, `build/` and `.cache/` of the checkout.

### Tests

```bash
# The tests of the most important functions. Needs Go and Node.js 22 or later.
go run ./scripts/test

# All connectors, for a release or after a change of the code that they share.
go run ./scripts/test connectors

# Everything: the core, all connectors, the interface and the release scripts.
go run ./scripts/test all
```

The first command runs the tests that [`scripts/essential-tests.json`](scripts/essential-tests.json) names, about 110 in under half a minute. They cover the vault, approvals, masking, the audit history, sign-in, sharing, AI app setup and updates. The other tests are off by default: run those of a package when you change it. [AGENTS.md](AGENTS.md#tests) lists the commands. Tests that need Docker stay off in all three runs, and tests of the Java modules are skipped until `scripts/check-go-connectors.sh` or Maven has built them.

### Build and test a local MCPB

From the repository root, run the following commands on macOS.

```bash
bash scripts/build.sh --mcpb
./dist/grai packages prefetch
open dist/grai.mcpb
```

The first build prepares the connector packages. Later runs of `--mcpb` reuse the matching index and its version while rebuilding the CLI and extension. Run `bash scripts/build.sh` after changing connector code, dependencies, descriptors or the release version. On Windows, use `dist/grai.exe` and open the bundle in Claude Desktop.

Prefetching from the checkout populates the local cache for an unpublished build. The copy inside Claude Desktop cannot see the checkout's adjacent packages. Use the same GRAI home and unset remote mirror overrides for this local test. When testing an Actions build, extract its matching runtime artifact under `packages/` beside the CLI. Each CLI embeds the hashes of its own packages.

To exercise first launch without touching the current account or opening Claude Desktop, run `go test -count=1 -run '^TestMCPBInstallCLI$' -v ./internal/e2e` on macOS or Linux. The test uses isolated homes and a loopback mirror.

### Publish a signed and notarized release

GitHub Actions builds all six targets on pushes to `main`, pull requests and manual runs. It checks the installers and packages, the parts that differ between systems and the most important functions, but not the connectors. Start the workflow by hand with **full** for the connectors, every other test, the race detector and all 469 tools. The signed release uses a separate local build so the Developer ID private key stays on the Mac.

Use a clean checkout on Apple silicon with Rosetta, a Developer ID Application identity, Go, JDK 25, Maven 3.9+, Node, Python 3.10+, CMake, full Xcode with `notarytool`, Docker and the Parallels CLI. If more than one signing identity is available, set `GRAI_CODESIGN_IDENTITY` to its certificate hash. Set the version in the repository and commit the notes under `docs/releases/vX.Y.Z.md`.

Save Apple credentials once with `xcrun notarytool store-credentials gaterook-notary`. For a different saved profile, set `GRAI_NOTARY_PROFILE`. For a separate Keychain, set `GRAI_NOTARY_KEYCHAIN` or run `git config --local grai.notaryKeychain /path/to/keychain-db` on the signing Mac. Keep credentials and submission logs private.

```bash
bash scripts/release.sh build 0.7.7
bash scripts/release.sh test 0.7.7
bash scripts/release.sh publish 0.7.7
```

On a busy Mac, run `GRAI_RELEASE_SERIAL=1 bash scripts/release.sh test 0.7.7` to finish the host checks before starting the Windows and Linux guests. The same tests run in both modes. They run the usual set of source tests and the tests of all connectors, and check every signed package on all systems.

The build writes to `dist/releases/<version>-<commit>/` and refuses to overwrite a previous build. The tests use Windows 11 ARM and Ubuntu 26.04 ARM64 with Parallels Tools and the shared Mac home directory. Override their names with `GRAI_WINDOWS_VM` and `GRAI_LINUX_VM`, and the Linux account with `GRAI_LINUX_USER` (default `parallels`). Linux x64 runs in Docker. Windows x64 runs under emulation.

Every release requires Apple notarization. `publish` submits the tested macOS code, checks both Apple logs and verifies every notarization ticket locally with `codesign` before pushing a tag. Run `bash scripts/release.sh notarize 0.7.7` after `test` to submit to Apple separately. A retry resumes the existing submissions for identical archives. The additional check on a fresh GitHub Mac is manual. See [macOS release requirements](docs/release-verification.md#macos-release-requirements).

Only `publish` writes to GitHub. It requires an authenticated `gh` CLI, pushes `main` and the version tag, uploads a draft, then verifies every remote digest before making it public. Retry the same command to resume a partial draft with the same notes and files. Existing tags and uploaded files are never overwritten. A third argument can specify the notes file.

Installed copies learn about a release only from [`update/manifest.json`](docs/release-verification.md#where-the-newest-version-comes-from) on GRAI's site. When the release is public and verified, `publish` puts its `manifest.json` there with one commit on `gh-pages` and waits until the site serves it. If this step fails, the release stays valid. Run the same command again, or the one that it prints if `main` has moved since.

### Check the connector release

```bash
# Compare the release with the original JVM contracts and run worker tests.
bash scripts/check-go-connectors.sh

# Include the local Docker databases and require all 469 successful executions.
GRAI_TEST_ALL_TOOLS=1 bash scripts/check-go-connectors.sh

# Compile the CLI and CGO-free workers for macOS, Linux and Windows.
bash scripts/check-cross-build.sh
```

The full check needs the [fixture images used in CI](.github/workflows/ci.yml) in the local Docker cache. See the [verification matrix](docs/go-connector-matrix.md#verification-boundary) for the checks performed with local databases and simulated services.
