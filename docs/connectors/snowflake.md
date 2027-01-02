# Snowflake

Databases, schemas, tables, query plans and read queries in Snowflake through its SQL API. Changes wait for approval.

## What you can ask

- “Which customers buy less than last year?” Runs at once
- “How many partitions would this query read?” Runs at once
- “Create a copy of the table orders for my test.” Waits for you

## Connect

1. Ask your AI app: **“Connect Snowflake through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Snowflake**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List Snowflake databases `snowflake_list_databases`: Databases the role sees, with their kind, owner and retention, and optionally the warehouses it may use with their state and size. SHOW only: needs no running warehouse. With a table list, only the databases it names.
- List Snowflake schemas and tables `snowflake_list_schemas`: Schemas and tables agents may use in one database, with row counts and sizes, from its INFORMATION_SCHEMA.
- Describe a Snowflake table `snowflake_describe_table`: Columns, types, nullability, defaults and comments of one table or view, with its row count and size.
- Explain a Snowflake query `snowflake_explain`: Snowflake's plan of one SELECT (EXPLAIN USING JSON): operations, tables, partitions total and assigned and bytes assigned, as a summary with the plan itself. Compiled, not run: no warehouse time. The same checks as snowflake_query.
- Run a read-only Snowflake query `snowflake_query`: One SELECT, WITH … SELECT, SHOW or DESCRIBE. Snowflake plans a SELECT first, and one whose plan changes data is refused. Rows are capped by the endpoint.
- List my recent jobs `snowflake_job_history`: The latest jobs this client started on this connection revision in this GRAI process, up to 24 hours ago. Use the handle for status or cancellation.
- Get my job's status `snowflake_job_status`: Check the provider's status for one job from this client's history.

### Waits for you (Changes)

- Change Snowflake data `snowflake_execute`: One INSERT, UPDATE, DELETE, MERGE, TRUNCATE or DDL statement. You approve the exact statement.
- Cancel my job `snowflake_job_cancel`: Ask a person to approve cancellation of one running job from this client's history.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (8)

| Setting | Default | What it does |
| --- | --- | --- |
| Account identifier (Required) |  | orgname-accountname, or an account locator with its region (xy12345.eu-central-1). Not a URL: GRAI connects to \<account>.snowflakecomputing.com. |
| Database |  | Where names without a database resolve; required with a schema. Empty: the user's default namespace. |
| Private connectivity | Off | Connect to \<account>.privatelink.snowflakecomputing.com: AWS PrivateLink, Azure Private Link or Google Private Service Connect. |
| Role |  | Use a role that can only read outside dev. Empty: the user's default role. |
| Schema |  | Where names without a schema resolve; needs Database. Write names with lower case or spaces in double quotes. |
| Tables |  | The tables agents may use, as DATABASE.SCHEMA.TABLE; * matches any characters, such as ANALYTICS.PUBLIC.*, and case doesn't matter. Empty: every table the role may read. |
| User (Required) |  | The login name GRAI signs in as. Grant it only roles that read: Snowflake has no read-only transaction, so its roles are the boundary. |
| Warehouse |  | Runs the statements: queries over tables need one. Empty: the user's default warehouse. |

Authentication (3)

| Setting | Default | What it does |
| --- | --- | --- |
| Sign in with (Required) | Key pair | Choices: Key pair, Programmatic access token |
| Private key (PEM) (Secret) |  | An unencrypted RSA key of at least 2048 bits, PKCS#8 or PKCS#1. Its public key is the user's RSA_PUBLIC_KEY; Test connection shows its fingerprint. Only if “Sign in with” is “Key pair” |
| Programmatic access token (Secret) |  | A token of the user, best restricted to a role that only reads. Snowflake accepts it only from addresses a network policy of the user allows. Only if “Sign in with” is “Programmatic access token” |

Advanced (1)

| Setting | Default | What it does |
| --- | --- | --- |
| Statement timeout |  | Snowflake cancels slower statements. Empty: the environment policy's statement timeout; with both, the shorter applies. |
