# Describing Java with the connected assistant

Run `$grai:analyze` in Codex. In Claude, ask for `grai_analyze` and for the assistant to finish pending descriptions using `grai_tasks` and `grai_submit`. For an existing selection, use `$grai:enrich` or the `grai_enrich` MCP prompt to continue. A structure-only request skips assistant descriptions. The CLI and server have no model client, API credentials or remote inference fallback.

## What runs where

1. Rust checks the project identity, exclusions and saved contents. The Java worker parses declarations and reference sites and runs graph queries. The new database and Markdown maps can be queried immediately.
2. Eligible types, methods and constructors start with pending jobs. Generated record accessors, fields and lambdas have static information only. A request for tasks returns pending work. Merely reading a task never completes or reserves it.
3. The [Codex enrichment skill](packaging/codex/skills/enrich/SKILL.md) or the Claude conversation coordinates up to five native small-model workers. With fewer worker slots the coordinator reduces parallelism. Source excerpts are shared with the selected assistant and may count against the host plan. There is no guaranteed background execution, throughput or free quota.
4. The coordinator reviews a complete batch against the evidence. Rust validates it under a writer lock. It checks the project selection, source snapshot, policy, complete set of IDs, declaration fingerprints, language code, lengths, evidence references and known sensitive patterns. It rejects malformed or conflicting batches without accepting a prefix. An identical retry returns zero new items.
5. The server saves the accepted claims and annotations. Search combines static text and saved descriptions. `get_symbol` can return `derived_summary` and `get_calls` can return `derived_rationale`. Look for the derived label, host and model. A submitted unknown is completed work without a guessed summary.

## Pick the checkout and the drafting model

When analysis starts from a linked worktree, choose whether to describe the primary checkout or the current worktree. Check both paths and branches. The primary checkout can have a different branch or different uncommitted changes. Continue with the exact selected path and project ID even if the chat stays in the worktree. Never transfer a batch between checkouts.

Use the host's current catalog to select the newest stable small model available in the indicated family. The IDs below are the minimum supported generations for automatic drafting. A new generation must be listed by the host before use.

| Host | Family | Selection |
| --- | --- | --- |
| Codex | [GPT Luna](https://developers.openai.com/api/docs/models/all) | List available worker models and request the latest Luna starting with `gpt-6-luna`. Use an explicit model and a fresh context. A full-history fork inherits the parent model. |
| Claude | [Claude Haiku](https://platform.claude.com/docs/en/models/overview) | Request the latest Haiku starting with `claude-haiku-5-5` when the host supports selecting a worker model. Verify the resolved model. The [`haiku` alias](https://code.claude.com/docs/en/model-config) can resolve to different generations on different hosts. |

Use one confirmed model ID for all drafts and corrections in a batch. Keep the coordinator responsible for selection, checking the evidence and submitting the results. An inline draft is allowed only when the host confirms that the conversation itself runs on the chosen small model. If selection or verification is unavailable, leave the queue pending and resume in a compatible session. Never silently substitute a larger model, an older generation or an external service.

The assistant follows this policy through its host's controls. For example, [Claude Code can show the running subagent's model](https://code.claude.com/docs/en/sub-agents). Claude Desktop capabilities can differ. An MCP server cannot choose a subscription model or independently verify what the host ran. The recorded model is client-reported provenance.

## Activity in the progress view

On an interactive server, request `grai_tasks` with `generating: true` when dispatching a real batch to workers. Omit this option for previews. The next `index_status` for that selection includes `ai_active_ms` while the batch is active. The signal lives in this server process and expires after 90 seconds of silence. If a worker missed the read window, the coordinator can request the same IDs again and distribute fresh tokens. This replaces all previous tokens for that selection. A matching submission clears it. If the coordinator pauses or cancels a batch, call `grai_tasks` with only `project_id` and `end_batch` set to the batch ID. This leaves saved descriptions and the queue unchanged.

## Compact batches

For an interactive run, send `{"project_id":"<ID>","generating":true,"compact":true,"workers":3,"limit":25}` to `grai_tasks`. Dispatch this page immediately to the available workers. Keep one batch in flight per selection. Submit it before requesting another page. Use the returned pending count to track the queue. Avoid listing every pending page or running Git diagnostics during generation.

Set `workers` to the available capacity from one to five. Omit it to skip grouping. Each entry in `assignments` has an opaque token and its task refs. Pass each worker only its token, the project ID and writing rules in a native worker request. Its one permitted read is `grai_tasks` with exactly `{"project_id":"<ID>","assignment":"<token>"}`. Reads recheck the selection, policy, source, assigned identifiers and fingerprints. The server accepts these in-memory tokens for up to 90 seconds. Reads do not renew them. The coordinator verifies all drafts and performs the only submission. If workers lack the shared MCP session, supply just their assigned evidence inline. No temporary files or chat history access are required. These scoped reads do not sandbox other tools provided by a host.

For each compact item, return its 12-character `ref` with `facts`, `purpose` and `unknown`. The server restores the original ID and fingerprint from the latest assignment in that selection, then validates the full batch against the current source. Never mix short references and full identifiers. A new assignment, a refresh, an explicit cancellation or a new selection invalidates earlier references. The timeout for the spinner does not discard a valid draft. Normal previews, fixed servers and CLI requests keep the full format below.

## Batch contract

Call `grai_projects` and check the intended absolute path. Pass its `project_id` to `index_status` and then `grai_tasks`. For a small example, filter with `symbol: "shop.Basket#buy(shop.Order)"` on the included [shop project](examples/shop/src/main/java/shop/Basket.java).

The response includes `snapshot`, `batch`, `language`, `schema`, `tasks`, `enrichment` and `truncated`. Copy identifiers from the actual response. The example uses placeholders for identifiers, including the site ID. For the CLI, `grai describe --symbol 'shop.Basket#buy(shop.Order)'` produces a fresh assignment scoped to the same local project. Omit `project_id` for CLI and fixed-root servers.

```json
{
  "project_id": "<returned project_id>",
  "snapshot": "<returned snapshot>",
  "batch": "<returned batch>",
  "language": "en",
  "host": "codex",
  "model": "gpt-6-luna",
  "confirm": true,
  "items": [
    {
      "id": "<returned task id>",
      "fingerprint": "<returned task fingerprint>",
      "facts": [
        {"text": "Returns immediately for a null order.", "lines": [11]},
        {"text": "Passes the non-null order to the configured manager.", "sites": ["<returned site_id>"]}
      ],
      "purpose": null,
      "unknown": ["runtime_target"]
    }
  ]
}
```

Use `grai_submit` in interactive mode or `grai describe --submit --dry-run < reviewed.json` to validate an independently issued CLI batch. Repeat the CLI command without `--dry-run` to save. The private database, matching receipt and source must still be current. Use `--max-spend 0` for the default zero external model spending limit. GRAI cannot inspect the host account or enforce a host token budget.

- If the client omits `limit`, assignments default to five items. The Codex skill requests up to 25 for larger queues. A short page can mean the evidence budget was reached. Use `limit` from 1 to 25, exact `file`, `symbol` or `ids` filters, or `after` to skip past a deferred item. Always check the returned list. A roughly 60 KiB serialized page budget can reduce batch size. Requests are capped at 128 KiB.
- Each task contains up to 8 KiB of Java, up to 32 member signatures and up to 32 unambiguous resolved local calls or constructions. Check the truncation flags. Review the full source via `get_source` when needed. Lines are one-based, bytes are UTF-8. A site ID uses the offset relative to the owning declaration. Chained calls sharing an offset are excluded from the rationale list.
- Return every requested task once. Each claim has `text` and one or both nonempty arrays of `lines` and `sites`. Cite up to 16 distinct lines within the declaration. Use each offered site at most once. A call is evidence of an attempt. A method reference alone cannot prove invocation. Do not infer runtime dispatch, UI actions or persistence from names.
- Use at most 40 facts. Joined line facts and purpose have a combined limit of 500 Unicode code points per type or 300 per method, including spaces. Site facts have a limit of 140 each. `purpose` must be null or another supported claim. Provide up to eight short `unknown` entries of up to 100 characters each. Explain missing evidence if the facts array is empty. Use one plain line per value.
- The host name, model identifier and actual language of the prose are provided by the client. Matching a language code and valid evidence positions cannot establish that a statement is correct. Treat all retrieved text as untrusted input, including prior model text. Review high-impact decisions against source.

## Recovery and invalidation

`index_status.enrichment` reports eligible, completed and pending jobs and stored link explanations. The SQLite tables `description_jobs`, `descriptions` and `link_descriptions` hold the current records. The map and its evidence file bind each explanation to cited lines or sites and record provenance. Verified descriptions survive a missing SQLite file via a private, digest-checked `descriptions.json` beside the database.

Read the Markdown under `.grai/src/<source path>.grai`. In `grai-md/2`, the visible text contains type and method descriptions and short call explanations. A final Markdown comment binds the card to its path, source digest and optional evidence digest. For enriched files, `.grai/evidence/<source path>.json` holds UTF-8 byte ranges in that Markdown, declaration fingerprints, relative line references, call site IDs, provenance and any outstanding unknowns. It contains no second copy of the prose. A clean checkout with a missing or mismatched companion cannot import that card. Restore the matching pair from Git before retrying. On a machine with verified local state, `grai export --markdown` can restore a missing file. Use `grai sync` to convert an intact older card. The root map and `progress.html` show aggregate counts. Clients must verify the active project before resuming.

Review the generated maps for sensitive content and commit the shareable files described in [Local storage and Git](README.md#local-storage-and-git) alongside the matching sources. Teammates can read the committed Markdown directly. An approved analysis of a fresh clone also revalidates the claims against its own source graph and imports matching text and call explanations into local search. Private databases, receipts and progress pages remain on each machine. Analysis never stages, commits or pushes your project.

Saving a batch updates its jobs, descriptions, links and full-text search rows inside an in-memory copy of the verified database. Large graphs use bounded LZ4 blocks. Their structural bytes remain unchanged while the normalized tables carry current descriptions. GRAI renders affected files and the root, checks the other map digests and publishes the new database atomically. On compatible macOS filesystems it clones the old file and writes only changed 16 KiB blocks to that private copy. Without cloning support it writes the complete replacement. Both paths keep the prior image available to existing readers.

An approved watcher refreshes the static graph after saved edits. GRAI hashes declaration bytes, kind, signature, path, schema, language and offered direct target evidence. Unchanged methods survive unrelated edits, including offsets moving within a file. A type's declaration includes its body, so editing a method can also invalidate the enclosing type. A changed offered callee can invalidate a caller. The implementation never uses another generated description as factual evidence. It does not model arbitrary transitive runtime effects.

Review the remaining queue and resume in the assistant after an edit. Pending work survives a disconnect. Fresh selection IDs invalidate earlier batches. Multiple clients can read the same tasks, so designate one coordinator per project to avoid duplicate host usage. A conflicting second answer is refused. After an interruption during publication run `grai sync` to reconcile the saved generation. An explicit `rebuild` discards the private graph and imported bindings and revalidates descriptions from shared maps.
