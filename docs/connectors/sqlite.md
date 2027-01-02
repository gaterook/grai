# SQLite

Tables, views, triggers, queries and their plans of a SQLite database file on this computer. Writes wait for approval.

## What you can ask

- “Which columns does the table settings have?” Runs at once
- “Which ten notes changed last?” Runs at once
- “Delete the notes of my test.” Waits for you

## Connect

1. Ask your AI app: **“Connect SQLite through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **SQLite**. Use an account that can only read if you need no changes.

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

Database file (1)

| Setting | Default | What it does |
| --- | --- | --- |
| Database file (Required) |  | An absolute path or ~/…, such as ~/projects/shop/db/development.sqlite3. An AI app can suggest a local file. Review the path before approving the connection. |

Advanced (4)

| Setting | Default | What it does |
| --- | --- | --- |
| Lock wait | 2 s | How long a call waits while another program writes to the file. |
| Enforce foreign keys | On | SQLite checks the file's foreign keys, and runs their ON DELETE and ON UPDATE actions, on approved changes, as most apps that use them do. |
| Pool size | 2 connections |  |
| Statement timeout |  | GRAI interrupts slower statements. Empty: the environment policy. |

## Also works with

- **PocketBase** Choose pb_data/data.db in PocketBase's folder. Approved changes skip PocketBase's API rules, hooks and realtime events.
