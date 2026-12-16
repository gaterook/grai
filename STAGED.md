# Inspect the Git index

Run these commands at a Git working tree root or supply its physical path with `--repo`.

```sh
grai sync --staged --dry-run
grai sync --staged src/main/java/shop/Checkout.java
```

The preview reads and verifies the Git index, blobs and exclusion rules. It reports the eligible file count, bytes and `staged_id` without publishing a graph. Temporary Git metadata is private and removed on exit.

A successful sync returns `staged_root`, the absolute path to a **separate local project**, and `database_path`, the absolute path to its private SQLite database. For example, with `jq` installed, the following commands reuse an existing snapshot when its inputs match.

```sh
snapshot=$(grai sync --staged | jq -er '.staged_root') || exit 1
grai --repo "$snapshot" check
grai --repo "$snapshot" query outline
grai --repo "$snapshot" serve
```

The last command starts a read-only stdio MCP server. It expects an MCP client on stdin.

## What the snapshot contains

- The complete eligible Java and TypeScript tree recorded in the current Git index, including unchanged dependencies. Project-relative path arguments are hints. The resolver expands them to all eligible staged sources and TypeScript resolution configs so a changed overload can affect callers in other files.
- Only raw stored blobs. A partially staged file contributes the version prepared for commit. Untracked files, unstaged edits, staged deletions and `git add -N` placeholders do not contribute source content.
- The intersection of the staged and saved exclusion policies. Both versions of `.gitignore`, `.graiignore` and `.grai/config.yaml` can restrict access. The usual generated-directory exclusions, source limits and high-confidence credential checks still apply. Source files that are not UTF-8 or have unsafe names are skipped and counted in `skipped`. Unrelated unsafe names in the Git index are ignored.
- Its own Markdown maps under `<staged_root>/.grai/`, with the database and receipt stored separately. The checkout's sources, Git index, ordinary GRAI index and watch approval remain unchanged.

## Storage and freshness

Each staged capture uses three locations under the current user's private `~/.grai/` directory.

| Path | Contents |
| --- | --- |
| `~/.grai/staged/<staged_id>/` | Eligible source copies and generated Markdown maps. This is the reported `staged_root`. |
| `~/.grai/db/<root-id>/` | The reported `database_path` ends in `index.db`. The same directory holds the `descriptions.json` and `descriptions.log` backups. |
| `~/.grai/<root-id>.json` | Integrity receipt for the staged project. |

The staged ID covers the checkout identity, selected source paths and hashes. The root ID identifies the staged directory itself. Use the reported paths to locate each item. Changed source inputs create a new directory and database. Repeated captures with matching inputs reuse the existing snapshot after verification.

`check` and queries verify the saved snapshot. Run `sync --staged` again after staging edits or changing exclusions to check the current Git index.

These files remain private on disk until removed. To retire a staged snapshot, record its `staged_root` and `database_path` first, stop its readers and remove only that snapshot's source directory, database directory and matching receipt. Other projects share the parent directories.

## Boundaries

The command requires Git at `/usr/bin/git`. It uses isolated metadata, an empty environment apart from fixed options, an unborn private HEAD and a copy of the checkout's checksummed index. The object reader verifies each selected blob against its SHA-1 or SHA-256 object ID. It uses neither checkout configuration nor hooks, external diff drivers, smudge filters, replacement refs, network fetches or project builds.

Ordinary repositories and linked worktrees with reciprocal metadata are supported. Resolve conflicts first. Separate unpaired Git directories, alternate object stores, split indexes requiring side files, checksum-free indexes and symlinked source or policy entries are unsupported. An unreadable, corrupt, over-budget or concurrently changed input fails the operation. If no eligible source files remain, use the preview for the zero-file inventory.
