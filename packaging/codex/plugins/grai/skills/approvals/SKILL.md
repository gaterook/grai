---
name: approvals
description: Review pending GRAI tool approvals and change requests, show 1-click approval cards with exact action inspection and SHA-256 digests, and verify the tamper-evident audit hash chain.
---

# Review approvals and activity in GRAI

GRAI protects mutating connector tool calls (`call_tool`) and privilege-expanding configuration changes (`commit_connection_draft`, `request_policy_change`) with exact-action inspection, canonical SHA-256 digest verification, and a tamper-evident hash-chained audit log. Approvals use **1-click Approve / Decline** (no PIN, TouchID, or passphrase prompt). All `DEV`, `STAGE`, and `PROD` connections run through GRAI's single unified `default` endpoint, while each approval card enforces the connection's own environment rules (`DEV`/`STAGE`/`PROD` banner, limits, masking, and required comment on `PROD` approvals).

## Handling pending approvals (`ap_...`)

1. When `call_tool`, `commit_connection_draft`, or `request_policy_change` returns `status: "pending_approval"` with a `handle`:
   - Call `approval_card(handle)` **once** using the canonical `ap_...` `handle` so the user can inspect the exact action and click **Approve** or **Decline** directly.
   - Present an unmistakable **Action Required / Требуется подтверждение** section (in the user's language) — **NEVER** hide links inside terse word lists like `MySQL · MongoDB · Redis`:
     1. A bold callout telling the user explicitly to **open the link below and click `Approve`** (or click **Approve** in the inline card).
     2. If multiple approvals are pending (`pendingCount > 1`), put the single unified queue link FIRST:
        `👉 [Open GRAI Approvals Queue & Confirm All (N pending)](<approvalsUrl>)`
     3. A bulleted list where each pending item clearly states **what** is being confirmed (`name`, `type`, `DEV`/`PROD`, target host:port or exact action, expiry time) + an explicit clickable action link:
        `→ [Open & Confirm <name>](<reviewUrl>)`
        (Also mention `grai approvals approve <handle> --digest <prefix>` if in a headless terminal.)
   - Poll `approval_status(handle, wait_seconds=15)` until it reaches a terminal state (`completed`, `rejected`, `expired`, `failed`, or `cancelled`).
2. **NEVER repeat the original mutating `call_tool`** while an approval is pending or running, and never fabricate or assume an approval outcome.
3. Every approval binds to the canonical **SHA-256 digest** (`digestPrefix >= 8` verified on Approve), live Row MACs, connection config version, and expiry deadline. If anything changes, a fresh approval is required.
4. Highlight any `ActionInspector` warnings prominently if the action text contains invisible/bidi control characters or confusable (look-alike) Unicode letters.

## Reviewing activity and verifying the audit chain

1. Call `list_activity(limit=50, verify_chain=true)` or `verify_audit_chain()` to inspect masked tool call & setup change history and verify cryptographic continuity of both SHA-256 hash chains and the vault HMAC head anchor.
2. Use `list_approvals(status="PENDING")` to inspect any waiting requests.
