# Microsoft Access

A Microsoft Access.accdb or.mdb file on this computer: read-only queries with row and time limits; changes wait for approval.

## What you can ask

- “Which tables and queries are in this Access file?” Runs at once
- “Which members have not paid this year?” Runs at once
- “Change the phone number of member 88.” Waits for you

## Connect

1. Ask your AI app: **“Connect Microsoft Access through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Microsoft Access**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it. The first test also fetches Java, because this connector needs it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List tables `access_list_tables`: The tables and saved select queries of the Access file, with their kind.
- Describe table `access_describe_table`: The columns of one table or saved query with their types, sizes, nullability, defaults and AutoNumber, its primary key and its indexes.
- Run a read-only query `access_query`: Runs one SELECT or WITH … SELECT in Access SQL ([names in brackets], 'text' or "text", #dates#, IIf, Nz, Format, DateAdd …) on the Access file, with row and time limits. GRAI opens the file read-only and runs the query in a read-only transaction. SELECT … INTO, LOAD_FILE, domain functions (DLookup, DSum …), NEXT VALUE FOR, FOR UPDATE and JDBC escapes are refused.

### Waits for you (Changes)

- Change the database `access_execute`: Runs one INSERT, UPDATE or DELETE, or CREATE TABLE, ALTER TABLE, DROP TABLE or CREATE INDEX on the Access file, only after a person approved exactly this statement, and writes it to the file once. LOAD_FILE, domain functions, queries, routines and rights are refused. A change is never retried.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (1)

| Setting | Default | What it does |
| --- | --- | --- |
| Database file (Required) |  | An absolute path or ~/…, such as ~/Documents/orders.accdb. An AI app can suggest a local file. Review the path before approving the connection. Password-protected files aren't supported. |

Limits (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Max rows | 1000 | Rows a query returns at most; the environment's row limit still applies |
| Statement timeout |  | GRAI stops slower statements. Empty: the environment policy. |
