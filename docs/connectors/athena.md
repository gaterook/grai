# Amazon Athena

Data catalogs, databases and SQL reads within a workgroup's limits. Changes wait for approval.

## What you can ask

- “How many requests ended with an error yesterday?” Runs at once
- “Where do the files of this table lie, and how is it partitioned?” Runs at once
- “Load the new partitions of the table logs.” Waits for you

## Connect

1. Ask your AI app: **“Connect Amazon Athena through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Amazon Athena**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List Athena data catalogs `athena_list_catalogs`: Data catalogs agents may use in the region.
- List databases of a catalog `athena_list_databases`: Databases agents may use in one data catalog. Pages with nextCursor.
- List tables of a database `athena_list_tables`: Tables and views of one database. Pages with nextCursor.
- Describe an Athena table `athena_describe_table`: Columns with types and comments, partition keys, the table type and its location.
- Run an Athena query `athena_query`: One SELECT, WITH, VALUES, SHOW, DESCRIBE or EXPLAIN in the connection's workgroup. Athena's own IO plan checks a query first: it must write no table and read only databases of the connection. Reports the data scanned; pages with nextCursor.
- List my recent jobs `athena_job_history`: The latest jobs this client started on this connection revision in this GRAI process, up to 24 hours ago. Use the handle for status or cancellation.
- Get my job's status `athena_job_status`: Check the provider's status for one job from this client's history.

### Waits for you (Changes)

- Change data or schema `athena_execute`: One INSERT, UPDATE, DELETE, MERGE, CREATE, ALTER, DROP, MSCK REPAIR TABLE, OPTIMIZE or VACUUM statement. You approve the exact text with the tables Athena's plan reads and writes.
- Cancel my job `athena_job_cancel`: Ask a person to approve cancellation of one running job from this client's history.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (6)

| Setting | Default | What it does |
| --- | --- | --- |
| Data catalog | AwsDataCatalog | The catalog of names without one: AwsDataCatalog for AWS Glue. |
| Default database |  | The database of table names without one. |
| Databases |  | The databases agents may use: database in the data catalog above, or catalog.database, * matching any characters. Every table Athena's plan reads must be in one of them. Empty: every database the credentials may read. |
| Query results location |  | Where Athena writes results, unless the workgroup sets its own. Empty: the workgroup's location, or results Athena keeps itself. |
| Region (Required) |  | The AWS region of the workgroup and its data catalogs. |
| Workgroup | primary | Every query runs here. Its per-query data limit is the cost boundary: set one, and let the workgroup override client-side settings. |

Credentials (7)

| Setting | Default | What it does |
| --- | --- | --- |
| Role to assume |  | With a role, GRAI limits each call to what it needs, enforced by AWS; empty: the credentials' own permissions apply. |
| Session policy | Each call's own permissions, enforced by AWS | Choices: Each call's own permissions, enforced by AWS (recommended), The role's permissions as they are |
| Session length | 900 s | How long a role session lasts, 900 to 3,600 seconds. |
| Credentials source (Required) | Access key | Choices: Access key, AWS profile on this computer |
| Access key ID |  | Only if “Credentials source” is “Access key” |
| Secret access key (Secret) |  | Only if “Credentials source” is “Access key” |
| Profile |  | A profile of ~/.aws/config or ~/.aws/credentials on this computer. Only if “Credentials source” is “AWS profile on this computer” |
