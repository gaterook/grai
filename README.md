# GRAI — GateRook AI Development Kit

GRAI is a Go + JVM local MCP gateway connecting **53 connector types** (52 packaged drivers plus the built-in Go `mcp-server`) and **71 compatible service cards** (124 total) to **Codex**, **Claude Desktop**, **Claude Code**, and **Cursor** across **macOS**, **Linux**, and **Windows** (`amd64` and `arm64`).

## Key Capabilities

- **Zero credentials in chat:** Secrets are imported directly by the local daemon from local files (`--dotenv`, `--properties`, `--yaml`, `--json`, `--pgpass`, `--whole`, `--parse-dsn`), environment variables, secret stores (`vault://`, `aws-sm://`, `gcp-sm://`, `azure-kv://`), or submitted via browser WebCrypto (`ECDH P-256 + HKDF-SHA256 + AES-256-GCM`).
- **Zero-prompt OS-protected master key (no PIN, TouchID, Windows Hello, or root):** On supported platforms, GRAI stores its 256-bit vault master key automatically in the OS keystore without interactive prompts or elevation — **Windows DPAPI** (`CRYPTPROTECT_UI_FORBIDDEN` + owner-only NTFS DACL), **Developer-ID-signed macOS Keychain** (`Security.framework` with user interaction disabled), or an **unlocked Linux Freedesktop Secret Service** (`org.freedesktop.secrets` over pure-Go D-Bus, never invoking `Unlock()`). When no OS keystore is available on initial creation (for example, headless Linux, SSH, containers, or unsigned local development builds), GRAI falls back to a hardened owner-only `~/.grai/vault/master.key` (`0600`, `O_NOFOLLOW`, owner UID check on Unix; owner-only NTFS DACL on Windows). Approvals use **1-click Approve / Decline** with exact action previews, `ActionInspector` hidden/confusable Unicode detection, canonical SHA-256 digest verification (`digestPrefix >= 8`), live pre-execution re-verification, and a tamper-evident hash-chained SQLite audit log.
- **Single unified endpoint:** One `default` endpoint serves all `DEV`, `STAGE`, and `PROD` connections together — no separate endpoints to create or switch between. Policies, tool modes, row/timeout limits, secret/PII masking, and approval badges are separated cleanly per connection (`name`, connector `type`, and `env`).
- **Single shared local daemon:** Multiple MCP hosts (Codex + Claude Desktop + Claude Code + Cursor) multiplex cleanly onto one lightweight daemon (`~/.grai/run/daemon.sock` on macOS/Linux; owner-only Named Pipe on Windows). The JVM plugin host starts lazily only on the first JVM connector call and idles down automatically.
- **Verified self-updater:** `grai update --check` / `grai update --apply` verifies SHA-256 checksums, atomically swaps the binary (with Windows `.old` cleanup), and triggers graceful daemon drain/restart handoff.

## Quick Install

The installers verify the CLI archive against `checksums.txt`. With a package-enabled release, the CLI is ready immediately after installation. A background process downloads the connector archives and their shared dependencies into `~/.grai/packages/archives`. The CLI pins the SHA-256 hashes. The first explicit use unpacks just the required files under `~/.grai/packages/active`. The connection form can request a selected package while you fill in the fields. Compatible cards share downloads.

**Java setup is automatic.** If no working Java 25+ is available, GRAI also downloads a verified [Azul Zulu JRE 25](https://www.azul.com/downloads/). It installs the private copy under `~/.grai/runtime/jre` on first use. System Java and `JAVA_HOME` are unchanged. Older releases without package support still use the synchronous runtime installer.

For on-demand downloads, pass `--no-runtime` on macOS/Linux or `-NoRuntime` on Windows, or set `GRAI_SKIP_RUNTIME=1`. These skip installation-time downloads. Older releases require a separate runtime installation in this mode. Set `GRAI_HOME` for a custom location and use the same value on subsequent runs.

```sh
grai packages status                       # Check archives and activated files
grai packages prefetch                     # Finish all downloads before going offline
grai packages prefetch postgres --background
grai packages prepare sqlite               # Activate SQL and its dependencies
```

The installer prints the path to a background log under `$GRAI_HOME/packages`. A failed transfer can be retried at first use or with `grai packages prefetch`. The built-in MCP client requires no driver download.

### macOS & Linux

```bash
curl -fsSL https://raw.githubusercontent.com/gaterook/grai/main/scripts/install.sh | sh
```

To install a specific release with the current installer, use the version flag.

```bash
curl -fsSL https://raw.githubusercontent.com/gaterook/grai/main/scripts/install.sh | sh -s -- --version v0.6.0
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/gaterook/grai/main/scripts/install.ps1 | iex
```

### Manual Download (GitHub Releases)

Download prebuilt archives, per-platform Claude Desktop `.mcpb` bundles, `grai-runtime-0.6.0.{tar.gz,zip}`, `checksums.txt`, and `manifest.json` from [GitHub Releases (`v0.6.0`)](https://github.com/gaterook/grai/releases/tag/v0.6.0).

> **Note:** Manual archives and the original `v0.6.0` scripts omit Java. Run the current installer above for automatic Java setup. Run `grai doctor` to check the selected Java path and connector JARs.

## Quick Start

### 1. Connect your AI client

```bash
# Codex (local plugin marketplace with skills, or --mode toml for ~/.codex/config.toml)
grai clients connect codex
grai clients connect codex --mode toml

# Claude Desktop (builds deterministic multi-platform .mcpb, or --config-json)
grai clients connect claude-desktop
grai clients connect claude-desktop --config-json

# Claude Code (local plugin marketplace)
grai clients connect claude-code

# Cursor (merges ~/.cursor/mcp.json preserving existing servers)
grai clients connect cursor
```

### 2. Ultra-Easy AI Repo Onboarding

Simply ask Codex or Claude:

> "Analyze this repository and add the needed connectors to GRAI."

GRAI handles onboarding without ever exposing secrets to the model:
1. The AI calls `scan_repo_connectors(path)` — the daemon safely scans `docker-compose.yml`, `.env*`, `application.yml`/`.properties`, Prisma, `go.mod`, `package.json`, `pom.xml`, `requirements.txt`, SQLite files, and `kubeconfig`, returning **zero secret values** plus ready-to-run `grai secret import` commands.
2. The AI stages non-secret config via `create_connection_draft`, runs `grai secret import --draft <id> --from-file <abs-path> --dotenv DATABASE_URL --parse-dsn` (or opens `open_connection_import` for encrypted WebCrypto entry), verifies connectivity via `test_connection_draft`, and calls `commit_connection_draft`.
3. You review the exact target & secret source metadata in the **1-click approval card** and click **Approve**.

### 3. Find and call connector tools

GRAI lists eligible connector tools directly until there are more than **40 distinct tool names** or their definitions exceed **100 KiB (102,400 bytes)**. The budget counts UTF-8 names, titles, descriptions and canonical JSON input schemas. In larger catalogs, `tools/list` keeps the gateway tools and up to ten frequently called connector tools from the last 30 days within the same budget. A tool with conflicting schemas across connections stays available through search.

- Use `find_tools({"query":"search error logs"})` to search across enabled connections. The search ranks names, titles, connection names and types, descriptions and arguments. Add `connection` to narrow the search or browse a connection without a query.
- Search returns eight matches by default. Set `limit` up to 20 and pass `nextOffset` as `offset` for the next page. Previews include up to three schemas and 600 characters per description.
- Request full definitions with `find_tools({"names":["sql_query"],"connection":"shop-db"})`. Up to ten distinct names are accepted. An explicit lookup can return a single schema larger than the automatic budget.
- Use `call_read_tool` for immediate reads and `call_tool` for other calls with the returned `connectionName`, `toolName` and arguments. Listed tools also accept direct calls. The same connection policies and approval checks apply to both paths.

Discovery uses locally reviewed definitions and never contacts upstream servers. Older external MCP connections gain searchable descriptions and schemas during their next successful connection test or health check if the live definitions still match their reviewed hashes.

## Uninstall

Run **one** of the following commands with the same `GRAI_HOME` as the installation (default `~/.grai`). Both commands automatically stop GRAI and disconnect its MCP bridges. You can leave Codex, Claude and Cursor open. Finish any active tool calls before uninstalling.

| Command | What happens |
| --- | --- |
| `grai uninstall` | Stops the daemon and removes the invoked executable, the private Java runtime, connector JARs, managed archives and staged client packages. Keeps connections, encrypted secrets, the vault key, audit history and plugin data for a reinstall. |
| `grai uninstall --purge` | Also permanently deletes the local database, audit history, plugin data and vault, including its master key. **There is no additional confirmation.** |

After a normal uninstall, reinstall with the same home and reconnect each client, for example with `grai clients connect codex`.

**Before purging**, check whether backups depend on the same master key. Removing it from macOS Keychain or Linux Secret Service makes those backups unreadable. If GRAI cannot access the keystore, it keeps the vault and database so you can retry from a session with access.

Both commands remove matching GRAI entries from the default Codex, Cursor and Claude Desktop configuration files. GRAI uses the Codex and Claude Code CLIs to unregister its dedicated local plugin marketplaces when available. Review any manual cleanup notices. Remove extensions installed from a `.mcpb` in Claude Desktop itself and check any custom `--config` or `--output` locations separately.

System Java, shared `PATH` entries, external secret sources and unrelated files in `GRAI_HOME` are preserved. On Windows the executable is renamed and a PowerShell helper deletes it after the command exits.

If you previously installed GRAI 0.5 or earlier, review `~/.local/share/grai`, `~/.local/state/grai` and the standalone `grai-install` skill separately. Neither command removes these older installations.

## CLI Reference

```bash
grai status [--json]            # Daemon, vault, JVM runtime, connections, update status
grai doctor [--json]            # Permissions, vault, audit chain, Java 25+, module checks
grai stop                       # Gracefully stop the shared local daemon
grai scan [path] [--json]       # Zero-disclosure repository connector scanner
grai open [console|connect|approvals]  # Open authenticated 127.0.0.1 loopback UI

grai connections list|show|draft|test|enable|disable|delete
grai secret import --draft <id> [--field /credentials/password] --from-file <abs-path> [--dotenv KEY|--properties KEY|--yaml PATH|--json PTR|--pgpass SPEC|--whole] [--parse-dsn] [--apply]
grai secret set --draft <id> --field /credentials/password

grai tools list|find|mode
grai approvals list|show|approve|reject
grai activity [--limit 50] [--verify-chain]
grai clients list|connect <codex|claude-desktop|claude-code|cursor>|revoke <id>
grai update [--check|--apply] [--version vX.Y.Z] [--url <manifest-or-release-url>] [--force]
grai uninstall                  # Remove GRAI and keep local data for reinstall
grai uninstall --purge          # Also permanently delete local data and the vault key
grai version
```

## Security Model

- **Vault & storage:** XChaCha20-Poly1305 encrypted secrets with AAD `secret:<id>:v<version>`, HMAC-SHA256 Row MACs on endpoints/connections/tool pairs/approvals, and keyring generation rollback protection in SQLite WAL (`0600`).
- **Response protection:** 6-stage `Masker` (per-call `Taint` + process-wide `SecretFingerprints` + secret rules + entropy + PII + `‹masked›`) and `ResultLimiter`.
- **External MCP rug-pull protection:** Canonical definition hash and `_meta.ui` pinning verified before every external MCP call; drift automatically resets the tool to `APPROVAL` and logs an audited setup change.
- **Audit integrity:** Append-only SQLite triggers + SHA-256 hash chain + vault HMAC head anchor verified via `grai activity --verify-chain` or `verify_audit_chain`.

## Building from Source

Requirements: Go 1.27+ (`CGO_ENABLED=1` on macOS for `Security.framework` Keychain support, `CGO_ENABLED=0` on Linux/Windows), Java 25+, Maven 3.9+.

```bash
# Build local binary, JVM plugin-host + 22 connector modules, and client bundles
./scripts/build.sh
```

The default build uses the 22 original JVM modules. The [Go connector profile](docs/go-connector-matrix.md) packages 50 Go drivers with 461 type/tool pairs in 24 archives. H2 and Microsoft Access retain their JVM drivers. The default distribution stays on the original runtime pending the remaining [acceptance checks](docs/connector-packages.md#compatibility-is-a-release-requirement).

Build the Go profile on the target platform with a native toolchain for DuckDB.

```bash
GRAI_CONNECTOR_BUILD=go bash scripts/build.sh
bash scripts/check-go-connectors.sh
```

Package-enabled releases require the CLI built with `dist/packages/overlay.json` and the matching `dist/packages/grai-runtime-*.gz` files alongside the CLI archives. The JVM profile's test-only `dist/packages/pilot` directory is excluded. A plain `go build` uses local runtime discovery.

The daemon reads two optional operator settings at startup. HTTP access requires an environment allowlist in addition to the connection's own base URLs. For example, `GRAI_HTTP_ALLOWED_BASE_URLS='{"dev":["https://api.example.test/v1"]}'` grants that prefix only in dev. Production requires HTTPS. SSH shell commands, file writes, Docker actions and service restarts outside runbooks are disabled by default. An operator can set `GRAI_SSH_EXEC_ENVS=dev,stage` to permit those actions in selected environments, subject to connection restrictions, endpoint limits and approvals.

For local testing, point `GRAI_BASE_URL` at an HTTPS mirror or a loopback HTTP server serving `dist/packages`. Set `GRAI_JAVA_BASE_URL` for a private mirror of the pinned JRE. An explicit `GRAI_RUNTIME_DIR` selects local JAR discovery. Run the offline comparison with the following command from the repository root after building.

```sh
GRAI_TEST_PACKAGE_DIR="$PWD/dist/packages" go test -count=1 -overlay dist/packages/overlay.json \
  -run '^Test(PackageParity|PackagedConnectors.*|PackageAccess)$' ./internal/ops
```
