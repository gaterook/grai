# Google Cloud Spanner

Tables, query plans and GoogleSQL or PostgreSQL queries in read-only transactions. Changes wait for approval.

## What you can ask

- “How many orders are open in each region?” Runs at once
- “Does this query scan the whole table?” Runs at once
- “Add an index on the column customer_id.” Waits for you

## Connect

1. Ask your AI app: **“Connect Google Cloud Spanner through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Google Cloud Spanner**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List Spanner tables `spanner_list_tables`: Tables and views of the database, with their schema, kind and the parent an interleaved table belongs to.
- Describe a Spanner table `spanner_describe_table`: Columns with their types, the primary key, indexes, the interleaving parent and, where the credentials may read it, the table's DDL.
- Explain a Spanner query `spanner_explain`: The plan of one query, as spanner_query takes it: its operators, table and index scans, distributed unions and rows, with the plan itself. mode plan (the default) runs nothing; mode profile runs the query in a read-only transaction and returns its statistics, not its rows.
- Run a Spanner query `spanner_query`: One GoogleSQL or PostgreSQL-dialect query, run in a read-only transaction in which Spanner refuses every change. Pages with nextCursor at the first page's snapshot; add ORDER BY for stable pages.

### Waits for you (Changes)

- Change data or schema `spanner_execute`: One INSERT, UPDATE or DELETE, committed in its own transaction, or one schema change (CREATE, ALTER, DROP). You approve the exact text.
- Execute a DML batch `spanner_batch_dml`: Run up to 100 DML statements in one Spanner transaction after approving the exact ordered statements and parameters.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Credentials (6)

| Setting | Default | What it does |
| --- | --- | --- |
| Delegation chain |  | Service accounts that pass the impersonation along, in order, as the IAM API names them. Usually empty. |
| Service account to impersonate |  | Recommended for stage and prod: calls borrow this service account's token for a few minutes. Grant it roles/spanner.databaseReader on the database. Empty: calls use the sign-in or key itself. |
| Token lifetime | 900 s | How long a borrowed token of the service account to impersonate lasts. |
| Billed project |  | The project whose API quota the calls use (x-goog-user-project); needs serviceusage.services.use. Empty: the credentials' own. |
| Authentication (Required) | Existing Google sign-in | Existing Google sign-in uses Application Default Credentials (ADC) on this computer, from gcloud auth application-default login. A service account key signs in as that service account. Choices: Existing Google sign-in (ADC), Service account key (JSON) |
| Service account key (Secret) |  | Only if “Authentication” is “Service account key (JSON)” |

Connection (3)

| Setting | Default | What it does |
| --- | --- | --- |
| Database (Required) |  | The database agents use. GoogleSQL and PostgreSQL-dialect databases both work. |
| Instance (Required) |  | The instance id, as gcloud spanner instances list shows it, not its display name. |
| Project (Required) |  | The Google Cloud project of the Spanner instance. |

Advanced (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Database role |  | A fine-grained access control role whose privileges every session gets, instead of the credentials' IAM access to the whole database. The credentials need roles/spanner.fineGrainedAccessUser and access to the role. |
| Local emulator REST endpoint |  | Dev connections only. The Spanner emulator's loopback HTTP endpoint, usually http://127.0.0.1:9020. Requests carry no Google credentials. |
