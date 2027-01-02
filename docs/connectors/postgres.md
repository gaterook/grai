# PostgreSQL

Schemas, tables, views, routines, queries and their plans on PostgreSQL 12 and later. Writes wait for approval.

## What you can ask

- “How many orders came in this week, and how much are they worth?” Runs at once
- “Why is this query slow? Show me its plan.” Runs at once
- “Set order 48213 to cancelled.” Waits for you

## Connect

1. Ask your AI app: **“Connect PostgreSQL through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **PostgreSQL**, or paste a connection string that starts with `postgres://`. Use an account that can only read if you need no changes.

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
| Database |  |  |
| Databases |  | Only these databases are available through this connection. |
| Host (Required) |  |  |
| Port (Required) | 5432 |  |

Credentials (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Password (Secret) |  | Leave empty when the server permits this user to connect without a password. |
| User (Required) |  | Use a user that can only read wherever you can. The test below shows what it may do. |

Advanced (9)

| Setting | Default | What it does |
| --- | --- | --- |
| Functions reads may call |  | Your own functions that only read: a name for calls without a schema, schema.name for calls with one. Reads may call built-in functions; any other one waits for approval, and on prod it is refused. |
| Connect timeout | 5 s |  |
| Default schema | public | Where table names without a schema resolve. Empty: public. |
| Discovery database | postgres | Connect here to load the database list. Change it when your account may not connect to postgres: template1 works on most servers. |
| Pool size | 2 connections |  |
| Schema allowlist |  | Only these schemas are available to agents. Empty: every schema the user may use. |
| Statement timeout |  | The database cancels slower statements. Empty: the environment policy. |
| CA certificate (PEM) |  | Only for a private CA, with Auto, verify-ca or verify-full. Empty: the system trust store. |
| SSL mode | Auto | Auto asks the server before signing in: when it offers TLS, the certificate and host name are verified as with verify-full; only a server without TLS gets an unencrypted connection. A certificate that fails verification is an error: add its CA below. Choices: Auto (TLS when the server offers it, verified), Off (disable), Encrypt, don't verify (require), Verify the CA (verify-ca), Verify the CA and host name (verify-full) |

A server that only an SSH server can reach works too: fill in **SSH tunnel** in the form.

## Also works with

- **Supabase** Supabase Postgres. Use the direct connection or the session pooler, and paste Supabase's CA certificate for full verification.
- **Neon** Neon serverless Postgres over verified TLS. Use the direct host: the pooled host runs PgBouncer in transaction mode.
- **Amazon Aurora and RDS for PostgreSQL** With a database user and password. For full verification, paste the Amazon RDS CA bundle.
- **Cloud SQL for PostgreSQL** With a database user and password, through the instance's IP and server CA certificate, or the Cloud SQL Auth Proxy on this computer.
- **AlloyDB for PostgreSQL** With a database user and password, through the instance's IP and the cluster's CA certificate, or the AlloyDB Auth Proxy on this computer.
- **Azure Database for PostgreSQL** Flexible server with a database user and password over verified TLS.
- **TimescaleDB** TimescaleDB and Tiger Cloud: hypertables read as tables and continuous aggregates as views.
- **PostGIS** PostgreSQL with PostGIS. The read-only spatial functions agents may call are listed under Advanced; add more there.
- **CockroachDB** Port 26257 with the cluster's CA certificate. CockroachDB implements only part of PostgreSQL's catalogs and functions.
- **YugabyteDB** YugabyteDB's YSQL API, on port 5433 by default.
- **EDB Postgres** EDB Postgres Advanced Server and EDB Postgres AI.
- **Greenplum** Greenplum's PostgreSQL interface; Greenplum 7 builds on PostgreSQL 12.
