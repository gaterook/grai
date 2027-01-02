# SSH log files

Read and search selected log files over SSH with bounded server-side commands.

## What you can ask

- “Which requests ended with 502 today?” Runs at once
- “Show the last 200 lines of the log of nginx.” Runs at once

## Use a key in production

A production connection signs in with a private key, never with a password. In a big log file, ask for the newest entries first, because a search through the whole file takes time. For Docker containers, services and disks, add the SSH connector as well.

## Connect

1. Ask your AI app: **“Connect SSH log files through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **SSH log files**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List allowed log files `ssh_logs_list`: List explicitly selected log files and their sizes. Optionally filter root-relative file names by literal text or a safe regular expression with query, matchMode and caseSensitive. Use returned file names with ssh_logs_read or ssh_logs_search.
- Read a log file `ssh_logs_read`: Read complete UTF-8 lines from a selected log file. Set tail for the latest N lines, or startLine/endLine for a line range. Scanning, output and deadline limits return an explicit continuation cursor.
- Search a log file `ssh_logs_search`: Search selected text or JSONL logs by literal text or a safe regular expression, time range and level. GRAI selects server-side grep/head/tail commands, including for tail and level filters. Omit scanBytes for normal searches; use maxLines to bound the answer. Follow nextCursor with the same filters until scanComplete.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (3)

| Setting | Default | What it does |
| --- | --- | --- |
| Host (Required) |  | The server's host name or IP address, not a ~/.ssh/config alias. |
| Port | 22 |  |
| User (Required) |  | A dedicated account with read access to the selected logs. |

Credentials (5)

| Setting | Default | What it does |
| --- | --- | --- |
| Authentication (Required) | Password | Choices: Password, Private key file, Private key |
| Password (Secret) |  | Only if “Authentication” is “Password” |
| Key passphrase (Secret) |  | Only if “Authentication” is “Private key file”, or if “Authentication” is “Private key” |
| Private key file |  | An absolute path on this computer or ~/…; OpenSSH or PEM. The file is read locally and is never uploaded. Only if “Authentication” is “Private key file” |
| Private key (Secret) |  | OpenSSH or PEM (PKCS#1, PKCS#8): ed25519, ECDSA or RSA ≥ 2048. Stored encrypted by GRAI. Only if “Authentication” is “Private key” |

Host key (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Known hosts |  | Optional known_hosts lines, hashed lines too. |
| Trusted host keys |  | Filled by Test connection after you confirm the fingerprint. |

Log format (8)

| Setting | Default | What it does |
| --- | --- | --- |
| Allowed log files |  | Exact file paths relative to the selected folder. New or rotated names are not allowed automatically. |
| Format | Detect text or JSON Lines | Auto detects JSON objects per line and otherwise reads plain text. Choices: Detect text or JSON Lines, Text, JSON Lines |
| JSON level field |  | Optional exact field name, dotted path or JSON Pointer. Empty detects level, severity or log.level. |
| Remote log folder |  | Choose an absolute folder on the SSH server. Symbolic links are not followed. |
| JSON timestamp field |  | Optional exact field name, dotted path or JSON Pointer, such as @timestamp, event.time or /event/time. Empty detects @timestamp, timestamp, time or ts. |
| Timestamp pattern |  | Optional Java date-time pattern for the text prefix or JSON timestamp, for example uuuu-MM-dd HH:mm:ss,SSS. Empty recognizes ISO timestamps and common year-month-day text dates. Include the year; dates without a year are not inferred. |
| Numeric timestamp unit | Unix milliseconds | Unit of numeric timestamps in JSON Lines. Text date strings are parsed independently. Choices: Unix milliseconds, Unix seconds |
| Time zone | UTC | Used only when a timestamp has no UTC offset. Use an IANA zone such as Europe/Madrid or UTC. Ambiguous daylight-saving times are reported as unparsed. |
