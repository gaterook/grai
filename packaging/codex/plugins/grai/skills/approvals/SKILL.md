---
name: approvals
description: Review pending GRAI tool approvals and change requests, show the chat card and direct the person to the full action and digest in GRAI, verify the tamper-evident audit hash chain, and finish with Quick Actions.
---

# Review approvals and activity in GRAI

GRAI protects mutating connector tool calls (`call_tool`) and privilege-expanding configuration changes (`commit_connection_draft`, `request_policy_change`) with exact-action inspection, canonical SHA-256 digest verification, and a tamper-evident hash-chained audit log. Only the person approves, in GRAI's own page: the card in the chat can decline a request or open it in GRAI (no PIN, TouchID, or passphrase prompt). You cannot approve anything yourself. All `DEV`, `STAGE`, and `PROD` connections run through GRAI's single unified `default` endpoint, while each approval card enforces the connection's own environment rules (`DEV`/`STAGE`/`PROD` banner, limits, masking, and required comment on `PROD` approvals).

## Handling pending approvals (`ap_...`) — the person approves in GRAI

1. When `call_tool`, `call_shared_tool`, `commit_connection_draft`, or `request_policy_change` returns `status: "pending_approval"` with a `handle`:
   - **IMMEDIATELY call `approval_card(handle)` ONCE right now** using the canonical `ap_...` `handle` to show the request in chat. The chat card and CLI can omit private preview text and its digest. The card lets the person decline or choose **Approve in GRAI** to review the full action in their signed-in browser. App names are self-reported labels. Check the target and action regardless of the label.
   - On a host that shows no cards, call `open_in_grai(screen: "approval", id: handle)` once: GRAI opens the request in the person's browser and returns no address.
   - **NEVER** run `grai mcp` through shell/bash/python — always call GRAI MCP tools directly over the active MCP session.
   - After showing `approval_card(handle)`, poll `approval_status(handle, wait_seconds=15)` until it reaches a terminal state (`completed`, `rejected`, `expired`, `failed`, or `cancelled`).
   - **Several requests at once (`pendingCount > 1`):** call `open_in_grai(screen: "approvals")` once so the person confirms them together in GRAI, and present a clear Action Required section with one bullet per item (`name`, `type`, `DEV`/`PROD`, target/action, expiry) — never hide them inside terse word lists like `MySQL · MongoDB · Redis`.
   - On Linux or WSL without a browser, ask the person to run `grai open approvals` in their own terminal. If GRAI cannot launch a browser, it prints a private one-time link and an SSH forwarding command. Have the person follow those instructions without sharing the link. Never fetch, open or paste the link yourself.
2. **NEVER repeat the original `call_tool` or `call_shared_tool`** while an approval is pending or running, and never assume approval from a browser opening or a CLI command succeeding. Only the signed-in page can approve.
3. Every approval binds to the canonical **SHA-256 digest** (`digestPrefix >= 8` verified on Approve), live Row MACs, connection config version, and expiry deadline. If anything changes, a fresh approval is required.
4. Highlight any `ActionInspector` warnings prominently if the action text contains invisible/bidi control characters or confusable (look-alike) Unicode letters.
5. **Finish with 2–4 effortless Quick Actions:** when an approval completes (especially a `create_connection` approval returning `whatYouCanDoNow`), present 2–4 concise next steps the user can ask or run immediately!

## Reviewing activity and verifying the audit chain

1. Call `list_activity(limit=50, verify_chain=true)` or `verify_audit_chain()` to inspect masked tool call & setup change history (including `ssh_host_key_auto_trusted` TOFU pinning events) and verify cryptographic continuity of both SHA-256 hash chains and the vault HMAC head anchor.
2. Use `list_approvals(status="PENDING")` to inspect any waiting requests.
