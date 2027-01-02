# Databricks SQL

Unity Catalog tables and Databricks SQL queries on a SQL warehouse. Changes wait for approval.

## What you can ask

- “What was the return rate of each product line?” Runs at once
- “Which columns does the table silver.orders have?” Runs at once
- “Stop the warehouse, nobody uses it now.” Waits for you

## Connect

1. Ask your AI app: **“Connect Databricks SQL through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Databricks SQL**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List Databricks catalogs `databricks_list_catalogs`: Unity Catalog catalogs agents may use.
- List schemas of a catalog `databricks_list_schemas`: Schemas agents may use in one catalog.
- List tables of a schema `databricks_list_tables`: Tables, views and their kinds in one schema.
- Describe a Databricks table `databricks_describe_table`: Columns with their types, partitioning, format and comment of one table or view.
- Run a Databricks SQL query `databricks_query`: One SELECT, WITH, VALUES, SHOW, DESCRIBE or EXPLAIN on the connection's SQL warehouse. Values as:name parameters. Pages with nextCursor.
- List my recent jobs `databricks_job_history`: The latest jobs this client started on this connection revision in this GRAI process, up to 24 hours ago. Use the handle for status or cancellation.
- Get my job's status `databricks_job_status`: Check the provider's status for one job from this client's history.

### Waits for you (Changes)

- Change data or tables `databricks_execute`: One INSERT, UPDATE, DELETE, MERGE, DDL or table maintenance statement. You approve the exact text.
- Start or stop the configured SQL warehouse `databricks_warehouse_action`: Start the stopped warehouse or stop the running warehouse. Starting it can incur costs. Stopping it can interrupt other users. Approval is the default.
- Cancel my job `databricks_job_cancel`: Ask a person to approve cancellation of one running job from this client's history.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Sign-in (4)

| Setting | Default | What it does |
| --- | --- | --- |
| Sign in with (Required) | A service principal | Give a service principal USE CATALOG, USE SCHEMA and SELECT on what agents read, and CAN USE on the warehouse. Choices: A service principal (OAuth machine-to-machine, recommended), A personal access token |
| Personal access token (Secret) |  | Only if “Sign in with” is “A personal access token” |
| Client ID |  | The service principal's application ID. Only if “Sign in with” is “A service principal (OAuth machine-to-machine, recommended)” |
| Client secret (Secret) |  | An OAuth secret of the service principal. GRAI exchanges it for a token of this workspace only. Only if “Sign in with” is “A service principal (OAuth machine-to-machine, recommended)” |

Connection (6)

| Setting | Default | What it does |
| --- | --- | --- |
| Default catalog |  | For tables named without a catalog; with Catalogs set, one of them. Empty: the workspace's default. |
| Catalogs |  | The catalogs agents may use; * matches any characters. Empty: every catalog the identity may use. |
| Workspace URL (Required) |  | The workspace's https address, as the browser shows it. |
| Default schema |  | For tables named without a schema; with Schemas set, one of them. Empty: default. |
| Schemas |  | The schemas agents may use: schema or catalog.schema, * matching any characters. Empty: every schema of the catalogs. |
| SQL warehouse ID (Required) |  | From the warehouse's Connection details: the ID that ends its HTTP path, /sql/1.0/warehouses/\<ID>. |

## Also works with

- **Azure Databricks** Azure Databricks workspaces and their SQL warehouses.
