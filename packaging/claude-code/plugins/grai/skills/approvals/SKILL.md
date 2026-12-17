---
name: approvals
description: Review pending GRAI tool approvals and change requests, show 1-click approval cards with exact action inspection and SHA-256 digests, and verify the tamper-evident audit hash chain.
---

# Review approvals and activity in GRAI

GRAI protects mutating connector tool calls (`call_tool`) and privilege-expanding configuration changes (`commit_connection_draft`, `request_policy_change`) with exact-action inspection, canonical SHA-256 digest verification, and a tamper-evident hash-chained audit log. Approvals use **1-click Approve / Decline** (no PIN, TouchID, or passphrase prompt).

## Handling pending approvals (`ap_...`)

1. When `call_tool`, `commit_connection_draft`, or `request_policy_change` returns `status: "pending_approval"` with a `handle`:
   - Summarize clearly **what** exact action or configuration change is requested, **which** connection and environment (`dev` / `stage` / `prod`) it targets, and **why** it is needed.
   - Call `approval_card(handle)` **once** so the user can inspect the exact action and click **Approve** or **Decline** directly. If inline widgets are unavailable, share the `reviewUrl` or the CLI command `grai approvals approve <handle> --digest <prefix>`.
   - Poll `approval_status(handle, wait_seconds=15)` until it reaches a terminal state (`completed`, `rejected`, `expired`, `failed`, or `cancelled`).
2. **NEVER repeat the original mutating `call_tool`** while an approval is pending or running, and never fabricate or assume an approval outcome.
3. Every approval binds to the canonical **SHA-256 digest** (`digestPrefix >= 8` verified on Approve), live Row MACs, connection config version, and expiry deadline. If anything changes, a fresh approval is required.
4. Highlight any `ActionInspector` warnings prominently if the action text contains invisible/bidi control characters or confusable (look-alike) Unicode letters.

## Reviewing activity and verifying the audit chain

1. Call `list_activity(limit=50, verify_chain=true)` or `verify_audit_chain()` to inspect masked tool call & setup change history and verify cryptographic continuity of both SHA-256 hash chains and the vault HMAC head anchor.
2. Use `list_approvals(status="PENDING")` to inspect any waiting requests.
