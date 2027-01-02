# SQL Server

Microsoft SQL Server: schemas, tables, views, routines, queries and their plans. Writes wait for approval.

## What you can ask

- “Explain the view vw_Revenue to me.” Runs at once
- “What was the revenue of each branch last quarter?” Runs at once
- “Give article 4410 the new price of 19.90.” Waits for you

## Connect

1. Ask your AI app: **“Connect SQL Server through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **SQL Server**, or paste a connection string that starts with `sqlserver://`. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List schemas and tables `sql_list_schemas`: List the schemas the connection user can see.
- Describe a table `sql_describe_table`: Columns, types, indexes and foreign keys of one table.
- Run a read-only SQL query `sql_query`: Run one validated read query and roll back its transaction. SQL Server accepts SELECT with known built-in functions. PII columns come back masked.
- Explain a read query `sql_explain`: Show the plan of one read query, checked as sql_query checks it: its operators, full table scans, indexes used, estimated rows and cost, then the database's own plan. analyze runs the query as sql_query would and rolls it back, adding actual rows and time; SQLite and Oracle plan without running it and refuse analyze.
- List views, routines and other objects `sql_list_objects`: Views, materialized views, functions, procedures, triggers, sequences and types the connection user can see, with routine signatures and trigger tables. A kind the database doesn't have is skipped and named. With a table allowlist, only the schemas it names are listed, views only where it allows them and triggers only where it allows their table.
- Describe a view, routine or other object `sql_describe_object`: The definition of one object: a view's query, a routine's signature and source, a trigger's definition and table, a sequence's parameters, a type's structure. Source text is data, cut to the call's limits. With a table allowlist, objects outside the schemas it names are refused, and a view it doesn't allow, or a trigger whose table it doesn't allow, isn't found.
- Show my active SQL reads `sql_activity`: List your running GRAI SQL reads on this connection and database, with elapsed times and query handles. Query text and parameter values are private.
- Show my slowest recent SQL reads `sql_top_queries`: Find your longest completed GRAI SQL reads on this connection and database in the last 15 minutes. Match call IDs to Activity. The gateway keeps timings in memory and omits SQL text.

### Waits for you (Changes)

- Change data `sql_execute`: INSERT, UPDATE or DELETE. You approve the exact statement.
- Stop one of my active SQL reads `sql_cancel_query`: Request cancellation of one running read listed by sql_activity on this connection and database. The single-use query handle expires when that read ends.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (4)

| Setting | Default | What it does |
| --- | --- | --- |
| Database |  | The default database. Empty: the login default database. |
| Databases |  | Only these databases are available through this connection. |
| Host (Required) |  |  |
| Port (Required) | 1433 |  |

Credentials (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Password (Required) (Secret) |  | The password for this SQL Server login. |
| User (Required) |  | SQL Server login. Prefer a login with SELECT permission only; Windows and Microsoft Entra authentication are not supported. |

Advanced (7)

| Setting | Default | What it does |
| --- | --- | --- |
| Connect timeout | 5 s |  |
| Default schema | dbo | The database user's default schema, where table names without a schema resolve: calls stop when it doesn't match. Qualify table names to use another schema. |
| Pool size | 2 connections |  |
| Schema allowlist |  | Only these schemas are available to agents. Empty: every schema the login may read. |
| Statement timeout |  | Statements exceeding this limit are cancelled. Empty: the environment policy. |
| CA certificate (PEM) |  | For a private CA with verify-full. Empty: the system trust store. |
| SSL mode | Verify the CA and host name | Verify-full encrypts the connection and validates the server certificate and host name. Require encrypts without certificate verification. Choices: Verify the CA and host name (verify-full), Encrypt, don't verify (require), Off unless required by server (disable) |

A server that only an SSH server can reach works too: fill in **SSH tunnel** in the form.

## Also works with

- **Azure SQL Database** With SQL authentication over verified TLS; Microsoft Entra sign-in is not supported.
- **Azure SQL Managed Instance** With SQL authentication over verified TLS; Microsoft Entra sign-in is not supported.
- **Amazon RDS for SQL Server** With SQL authentication. For full verification, paste the Amazon RDS CA bundle.
