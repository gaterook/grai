# DuckDB

A DuckDB database file on this computer: read-only queries with row, memory and time limits; changes wait for approval.

## What you can ask

- “Which tables are in this file, and how big are they?” Runs at once
- “Summarize the trips by month and city.” Runs at once
- “Create a table with the totals of each month.” Waits for you

## Connect

1. Ask your AI app: **“Connect DuckDB through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **DuckDB**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it. The first test also fetches Java, because this connector needs it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- Run a read-only query `duckdb_query`: Runs one read-only statement on the DuckDB database file: SELECT, WITH … SELECT, FROM …, VALUES, TABLE, PIVOT, UNPIVOT, DESCRIBE, SHOW, SUMMARIZE or EXPLAIN. DuckDB opens the file read-only, with external access off and its settings locked, and the call has row, memory and time limits. read_parquet, read_csv, read_json, read_text, read_blob and glob read only absolute paths inside the connection's data folders (current_setting('allowed_directories') lists them). ATTACH, COPY, EXPORT, INSTALL, LOAD, SET, PRAGMA, CALL, transactions and SQL run from text (query()) are refused.
- List tables `duckdb_list_tables`: The tables and views of the database file by schema: kind, estimated rows, number of columns and comment.
- Describe table `duckdb_describe_table`: The columns of one table or view with their types, nullability, defaults and comments, its primary key, constraints and indexes, and its CREATE statement.

### Waits for you (Changes)

- Change the database `duckdb_execute`: Runs one INSERT, UPDATE, DELETE or DDL statement (CREATE, ALTER, DROP, TRUNCATE, COMMENT ON) on the database file, only after a person approved exactly this statement. DuckDB runs it as one transaction on its own read-write instance, with external access off and its settings locked. COPY, ATTACH, EXPORT, secrets, temporary objects and statements that change data inside a query are refused. A change is never retried.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Database file (Required) |  | An absolute path or ~/…, such as ~/projects/analytics/warehouse.duckdb. An AI app can suggest a local file. Review the path before approving the connection. |
| Data folders |  | Folders whose Parquet, CSV and JSON files queries may read with read_parquet, read_csv and read_json, such as ~/projects/analytics/data; not the folder that holds the database file. Empty: queries read only the database file. Only you choose them: an AI import can't. |

Limits (4)

| Setting | Default | What it does |
| --- | --- | --- |
| Max rows | 1000 | Rows a query returns at most; the environment's row limit still applies |
| Statement timeout |  | GRAI stops slower statements. Empty: the environment policy. |
| Memory limit | 512 MB | Memory DuckDB may use for one call. A query that needs more fails: nothing spills to disk. |
| Threads | 2 | Threads DuckDB may use for one call |
