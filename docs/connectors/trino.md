# Trino / Presto

Catalogs, schemas and SQL reads checked by Trino's own plan. Changes wait for approval.

## What you can ask

- “Compare the orders in PostgreSQL with the events in the data lake.” Runs at once
- “Which catalogs can I use?” Runs at once
- “Create a table with yesterday’s result.” Waits for you

## Connect

1. Ask your AI app: **“Connect Trino / Presto through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Trino / Presto**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List Trino catalogs `trino_list_catalogs`: Catalogs agents may use on the coordinator.
- List schemas of a catalog `trino_list_schemas`: Schemas of one catalog.
- List tables of a schema `trino_list_tables`: Tables and views of one schema, optionally matching a LIKE pattern.
- Describe a Trino table `trino_describe_table`: Columns with their types and comments, and the table's comment.
- Run a Trino query `trino_query`: One SELECT, WITH, VALUES, SHOW, DESCRIBE or EXPLAIN. Trino's own IO plan checks it first: it must write no table and read only catalogs of the connection. Results end at the row limit: Trino can't resume a query, so narrow it to see more.
- List my recent jobs `trino_job_history`: The latest jobs this client started on this connection revision in this GRAI process, up to 24 hours ago. Use the handle for status or cancellation.
- Get my job's status `trino_job_status`: Check the provider's status for one job from this client's history.

### Waits for you (Changes)

- Change data or schema `trino_execute`: One INSERT, UPDATE, DELETE, MERGE, CREATE, ALTER, DROP, COMMENT, TRUNCATE, ANALYZE or REFRESH statement. You approve the exact text with the tables Trino's plan reads and writes.
- Cancel my job `trino_job_cancel`: Ask a person to approve cancellation of one running job from this client's history.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Authentication (4)

| Setting | Default | What it does |
| --- | --- | --- |
| Sign in with (Required) | User and password | Choices: User and password, JWT bearer token, No authentication (dev, or a coordinator on this computer) |
| User |  | Statements run as this user. Give it read access only wherever you can: Trino's access control is the boundary. With a JWT, empty means the token's user. |
| Password (Secret) |  | Stored encrypted by GRAI. It travels over TLS only, unless the coordinator runs on this computer. Only if “Sign in with” is “User and password” |
| JWT (Secret) |  | Sent as a bearer token, over TLS only unless the coordinator runs on this computer. Only if “Sign in with” is “JWT bearer token” |

Connection (6)

| Setting | Default | What it does |
| --- | --- | --- |
| CA certificate (PEM) |  | Only for a private CA. Empty: the system trust store. |
| Default catalog |  | The catalog of table names without one; required with a default schema. Empty: every name needs its catalog. |
| Catalogs |  | The catalogs agents may use; * matches any characters. Every table Trino's plan reads must be in one of them. Empty: every catalog the user may read. |
| Engine | Trino | Trino, or Presto (prestodb) with its X-Presto headers; the form fills it in from the coordinator's /v1/info. Choices: Trino, Presto |
| Default schema |  | The schema of table names without one; needs a default catalog. |
| Coordinator URL (Required) |  | The coordinator, with https:// (or http:// on this computer) and its port. |

Advanced (1)

| Setting | Default | What it does |
| --- | --- | --- |
| Data scanned per statement |  | Trino stops a statement that reads more from storage (query_max_scan_physical_bytes). Trino only; empty: Trino's own limit. |

A server that only an SSH server can reach works too: fill in **SSH tunnel** in the form.

## Also works with

- **Starburst** Starburst Galaxy and Starburst Enterprise through the Trino connector.
