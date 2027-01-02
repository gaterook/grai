# MySQL

MySQL 8 and MariaDB: schemas, tables, views, routines, queries and their plans. Writes wait for approval.

## What you can ask

- “Which customers ordered twice this month?” Runs at once
- “Which indexes does the table orders have?” Runs at once
- “Correct the city of customer 1207 to Leipzig.” Waits for you

## Connect

1. Ask your AI app: **“Connect MySQL through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **MySQL**, or paste a connection string that starts with `mysql://`. Use an account that can only read if you need no changes.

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
| Database |  | The default database. Empty: none; qualify tables with their database. |
| Databases |  | Only these databases are available through this connection. |
| Host (Required) |  |  |
| Port (Required) | 3306 |  |

Credentials (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Password (Secret) |  | Leave empty when the server permits this user to connect without a password. |
| User (Required) |  | Use a user that can only read wherever you can. The test below shows what it may do. |

Advanced (8)

| Setting | Default | What it does |
| --- | --- | --- |
| Allow public key retrieval | On | Lets a fake server capture the password; prefer TLS. Needed without TLS for caching_sha2_password users. |
| Functions reads may call |  | Your own functions that only read: a name for calls without a database, database.name for calls with one. Reads may call built-in functions; any other one waits for approval, and on prod it is refused. |
| Connect timeout | 5 s |  |
| Pool size | 2 connections |  |
| Database allowlist |  | Only these databases are available to agents, within the selected ones. Empty: every database the user may use. |
| Statement timeout |  | The database cancels slower statements. Empty: the environment policy. |
| CA certificate (PEM) |  | For a private CA with verify-ca or verify-full. Empty: the system trust store. |
| SSL mode | Auto | Auto encrypts when the server offers TLS, without checking its certificate, and connects unencrypted when it doesn't. verify-full checks the certificate and host name. Choices: Auto (TLS when the server offers it, not verified), Off (disable), Encrypt, don't verify (require), Verify the CA (verify-ca), Verify the CA and host name (verify-full) |

A server that only an SSH server can reach works too: fill in **SSH tunnel** in the form.

## Also works with

- **MariaDB** MariaDB Server and MariaDB Cloud through the MySQL connector.
- **Amazon Aurora and RDS for MySQL** With a database user and password. For full verification, paste the Amazon RDS CA bundle.
- **Cloud SQL for MySQL** With a database user and password, through the instance's IP and server CA certificate, or the Cloud SQL Auth Proxy on this computer.
- **Azure Database for MySQL** Flexible server with a database user and password over verified TLS.
- **PlanetScale** PlanetScale's MySQL endpoint over verified TLS, with a branch's user and password.
- **Vitess** Vitess through vtgate's MySQL port.
- **TiDB** TiDB and TiDB Cloud, on port 4000 by default.
- **SingleStore** SingleStore Helios and self-managed SingleStore through the MySQL protocol.
- **Percona Server for MySQL** Percona Server for MySQL and Percona XtraDB Cluster.
- **OceanBase** OceanBase in MySQL mode, on port 2881 by default.
- **PolarDB for MySQL** Alibaba Cloud's PolarDB for MySQL.
- **StarRocks** StarRocks through the frontend's MySQL port, 9030 by default.
- **Apache Doris** Apache Doris through the frontend's MySQL port, 9030 by default.
