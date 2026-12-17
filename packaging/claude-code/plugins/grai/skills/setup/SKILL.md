---
name: setup
description: Set up GRAI (GateRook AI Development Kit), scan a repository for needed connectors with zero secret disclosure, verify daemon health, and activate connections with 1-click approval.
---

# Set up GRAI & onboard a repository

Guide the user through checking their local GRAI daemon and onboarding repository connectors cleanly without ever placing secrets into chat.

## 1. Check daemon & existing connections

1. Call `grai_status` and `list_connections` to inspect:
   - Shared local daemon health (`~/.grai/run/daemon.sock` on macOS/Linux, owner-only Named Pipe on Windows).
   - Auto-opened file vault (`~/.grai/vault/master.key`, 0600 — **no PIN, TouchID, or master-key passphrase required**).
   - Discovered JVM connector modules (52 JVM types + native `mcp-server` = 53 types, 124 catalog cards).
   - Existing connections, active client grants, and whether an update is available (`grai update --apply`).
   - **Single unified endpoint:** GRAI uses ONE single endpoint (`default`) for ALL connections (`DEV`, `STAGE`, and `PROD`). Never create or ask for a separate PROD endpoint — policies, tool modes, limits, masking, and approval badges are separated per connection by its name, type, and `env` (`dev`/`stage`/`prod`).

## 2. Zero-secret repository onboarding (first-try flow)

When the user asks to analyze a repository and add the needed connectors to GRAI:

1. **Scan safely in the daemon:** call `scan_repo_connectors(path="<abs-repo-path>")`.
   - GRAI scans `docker-compose.yml`, `.env*`, `application.yml`/`.properties`, `prisma/schema.prisma`, `package.json`, `pom.xml`, `go.mod`, `requirements.txt`, `pyproject.toml`, SQLite files, and `kubeconfig` locally inside the daemon.
   - It returns **ZERO secret values** — only non-secret config (`host`, `port`, `database`, `user`) plus ready-to-run `grai secret import` CLI commands in `secretHints[].cliTemplate`.
2. **Verify schemas if needed:** use `list_connector_types(query)` and `get_connector_schema(type)` to confirm config keys and secret pointers.
3. **Stage each draft:** call `create_connection_draft(name, type, env, config)` with non-secret config only. (Never pass passwords/tokens in `config`.)
4. **Import credentials without reading them:**
   - **Preferred CLI import:** run the exact command from `secretHints[].cliTemplate`, e.g.:
     ```bash
     grai secret import --draft <draft_id> --from-file /abs/path/.env --dotenv DATABASE_URL --parse-dsn
     ```
     (`--parse-dsn` automatically merges host/port/db/user into the draft and encrypts the password directly into `~/.grai/vault`!)
   - **Interactive widget / loopback form:** or call `open_connection_import(type)` so the human enters or picks secrets via WebCrypto ECDH P-256 + AES-256-GCM encryption.
   - **Hidden terminal entry:** or have the human run `grai secret set --draft <draft_id> --field /credentials/password`.
5. **Test before activating:** call `test_connection_draft(draft_id)` to verify reachability, TLS, and permissions.
6. **Commit via 1-click inline approval:** call `commit_connection_draft(draft_id)`. **IMMEDIATELY** call `approval_card(handle)` **once** (passing the canonical `ap_...` `handle`) so the user sees the interactive Approve/Decline confirmation card **INLINE IN CHAT**, then poll `approval_status(handle, wait_seconds=15)`.

### Inline Chat Confirmation Rule (Primary Flow)

- **ALWAYS call `approval_card(handle)` INLINE IN CHAT FIRST** whenever `call_tool`, `commit_connection_draft`, or `request_policy_change` returns `status: "pending_approval"`!
- **Do NOT** ask the user to click an external browser link instead of calling `approval_card(handle)`.
- **NEVER** shell out to `grai mcp` via bash, python, or subprocess — always invoke GRAI MCP tools directly over the active MCP connection.
- **Browser links are FALLBACK ONLY** (for terminal-only CLI hosts without inline widgets, or when reviewing a batch of multiple setup approvals at once):
  - When falling back to browser links (or batch-confirming N > 1 setup connections), NEVER hide links inside compact inline word lists like `DEV — MySQL · MongoDB · Redis · OpenSearch`. Put `👉 [Open GRAI Approvals Queue & Confirm All (N pending)](<approvalsUrl>)` first, followed by one clear bullet per item (`name`, `type`, `DEV`/`PROD`, target host:port, expiry, and `→ [Open & Confirm <name>](<reviewUrl>)`).

## 3. Verify available tools

After activation, call `find_tools(connection="<name>")` to inspect read-only vs. approval-gated tools. Use `call_read_tool` for reads and `call_tool` for writes/mutations.
