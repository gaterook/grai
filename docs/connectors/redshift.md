# Amazon Redshift

Schemas, tables and SQL queries in read-only transactions on Amazon Redshift. Changes wait for approval.

## What you can ask

- “How did revenue develop over the last 12 months?” Runs at once
- “Which tables are in the schema marketing?” Runs at once
- “Delete the test rows from the table events.” Waits for you

## Connect

1. Ask your AI app: **“Connect Amazon Redshift through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Amazon Redshift**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List Redshift schemas `redshift_list_schemas`: Schemas of the connection's database.
- List tables of a schema `redshift_list_tables`: Tables, views and their kinds in one schema.
- Describe a Redshift table `redshift_describe_table`: Columns of one table or view with their types, nullability and defaults.
- Run a Redshift SQL query `redshift_query`: One SELECT, WITH, SHOW or EXPLAIN, run in a READ ONLY transaction that is rolled back. Values as:name parameters. Pages with nextCursor.
- List my recent jobs `redshift_job_history`: The latest jobs this client started on this connection revision in this GRAI process, up to 24 hours ago. Use the handle for status or cancellation.
- Get my job's status `redshift_job_status`: Check the provider's status for one job from this client's history.

### Waits for you (Changes)

- Change data or schema `redshift_execute`: One INSERT, UPDATE, DELETE, MERGE or DDL statement. You approve the exact text with Redshift's plan and row estimate.
- Cancel my job `redshift_job_cancel`: Ask a person to approve cancellation of one running job from this client's history.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Credentials (7)

| Setting | Default | What it does |
| --- | --- | --- |
| Role to assume |  | With a role, GRAI limits each call to this warehouse, database and sign-in, enforced by AWS; empty: the credentials' own permissions apply. |
| Session policy | Each call's own permissions, enforced by AWS | Choices: Each call's own permissions, enforced by AWS (recommended), The role's permissions as they are |
| Session length | 900 s | How long a role session lasts, 900 to 3,600 seconds. |
| Credentials source (Required) | Access key | Choices: Access key, AWS profile on this computer |
| Access key ID |  | Only if “Credentials source” is “Access key” |
| Secret access key (Secret) |  | Only if “Credentials source” is “Access key” |
| Profile |  | A profile of ~/.aws/config or ~/.aws/credentials on this computer. Only if “Credentials source” is “AWS profile on this computer” |

Connection (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Database (Required) | dev | The database the Data API connects to: dev unless the cluster or namespace was made with another. |
| Region (Required) |  | The AWS region of the cluster or workgroup. |

Database sign-in (3)

| Setting | Default | What it does |
| --- | --- | --- |
| Sign in as (Required) | The AWS identity | The Data API signs in for each call. GRAI never sees a database password. Choices: The AWS identity (IAM:user or IAMR:role), A database user, with temporary credentials (clusters), The user of a Secrets Manager secret |
| Database user |  | Give it SELECT on the schemas agents read, and nothing more for reads. Only if “Sign in as” is “A database user, with temporary credentials (clusters)” |
| Secret |  | Its ARN or name. The Data API reads its username and password; GRAI doesn't. Only if “Sign in as” is “The user of a Secrets Manager secret” |

Warehouse (3)

| Setting | Default | What it does |
| --- | --- | --- |
| Type (Required) | Provisioned cluster | Choices: Provisioned cluster, Redshift Serverless workgroup |
| Cluster identifier |  | The identifier of a provisioned cluster in the region. Only if “Type” is “Provisioned cluster” |
| Workgroup |  | Its name, or its ARN: with the ARN, the session policy names this workgroup only. Only if “Type” is “Redshift Serverless workgroup” |
