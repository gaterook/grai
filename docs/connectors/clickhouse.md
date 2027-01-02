# ClickHouse

Bounded analytics queries, approved row changes and cancellation of your active reads.

## What you can ask

- “How many events came in per hour today?” Runs at once
- “Which tables take the most space on disk?” Runs at once
- “Delete the rows of the import that failed.” Waits for you

## Connect

1. Ask your AI app: **“Connect ClickHouse through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **ClickHouse**, or paste a connection string that starts with `clickhouse://`. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- Run a read-only query `clickhouse_query`: Runs one read-only query: SELECT, WITH … SELECT, SHOW, DESCRIBE, EXPLAIN or EXISTS. ClickHouse runs it with readonly=1, a row limit and a time limit; table functions that reach other systems (url, s3, remote, file, …) and FORMAT, SETTINGS or INTO OUTFILE clauses are refused.
- List databases `clickhouse_list_databases`: The databases this user can see, with their engines and how many tables each has.
- List tables `clickhouse_list_tables`: The tables of one database (the connection's when not given): engine, rows, size on disk and comment, largest first.
- Describe table `clickhouse_describe_table`: The columns of one table with their types, defaults and comments, and its engine, sorting key, partition key and size.
- Explain a query `clickhouse_explain`: How ClickHouse would run a read-only query, without running it: the plan, the pipeline, an estimate of the rows and marks it reads, or the query as ClickHouse rewrites it.
- Running queries `clickhouse_running_queries`: Lists the active reads submitted by this client on this connection, with cancellation handles and elapsed time.

### Waits for you (Changes)

- Change table rows `clickhouse_execute`: Insert rows, or update or delete rows matching every equality in where. A person approves the exact statement.
- Cancel an active query `clickhouse_cancel_query`: Cancels one active read submitted by this client and connection. A person approves the handle.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (6)

| Setting | Default | What it does |
| --- | --- | --- |
| Database | default | The database queries run in when they don't name one |
| Databases |  | Databases selected for this connection. |
| Host (Required) |  | The ClickHouse server: clickhouse.acme.internal, or the host of a ClickHouse Cloud service |
| Password (Secret) |  | Leave empty for a user without a password, such as the default user of a local server. |
| Port | 8443 | The HTTP interface: 8443 with TLS (ClickHouse Cloud), 8123 without. The connector may reach only these two ports. |
| User (Required) | default | Best a user that can only read. GRAI also sends readonly=1 with every query. |

TLS and limits (3)

| Setting | Default | What it does |
| --- | --- | --- |
| Max execution time (s) | 30 | ClickHouse stops a query that runs longer (max_execution_time) |
| Max rows | 1000 | Rows a query returns at most; the environment's row limit still applies |
| TLS | On | https:// to the HTTP interface: on for port 8443, off for 8123. Without TLS the connector reaches only a private address the environment's policy allows. |
