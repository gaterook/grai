# Google BigQuery

Datasets, tables, free row previews and dry runs, and GoogleSQL queries with a cost limit. Changes wait for approval.

## What you can ask

- “Which campaigns brought the most customers this quarter?” Runs at once
- “How much data would this query read?” Runs at once
- “Save the result as the table report_march.” Waits for you

## Connect

1. Ask your AI app: **“Connect Google BigQuery through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Google BigQuery**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List BigQuery datasets `bigquery_list_datasets`: Datasets agents may use in the connection's project.
- List tables of a dataset `bigquery_list_tables`: Tables, views and their kinds in one dataset.
- Describe a BigQuery table `bigquery_describe_table`: Columns with nested fields, partitioning, clustering, row count, size and a view's query.
- Preview rows of a BigQuery table `bigquery_preview_rows`: Stored rows of one table or table snapshot through tabledata.list: free, no query and no bytes billed, typed as bigquery_query types them. Views and external tables store no rows: query them instead. Pages with nextCursor.
- Dry-run a GoogleSQL statement `bigquery_dry_run`: BigQuery's dry run of one statement: its type, the bytes it would process against the connection's limit, the tables it reads and a SELECT's columns. Free: nothing runs and nothing is billed, so DML and DDL may be dry-run too.
- Run a GoogleSQL query `bigquery_query`: One SELECT, checked by a free dry run before it runs: BigQuery must call it a SELECT of allowed tables within the connection's byte limit. Pages with nextCursor.
- List BigQuery routines `bigquery_list_routines`: Names, types and languages of routines in one allowed dataset. No routine bodies are returned.
- List BigQuery models `bigquery_list_models`: Names and types of models in one allowed dataset.
- List my recent jobs `bigquery_job_history`: The latest jobs this client started on this connection revision in this GRAI process, up to 24 hours ago. Use the handle for status or cancellation.
- Get my job's status `bigquery_job_status`: Check the provider's status for one job from this client's history.

### Waits for you (Changes)

- Change data or schema `bigquery_execute`: One DML or DDL statement. You approve the exact text with the bytes it processes.
- Cancel my job `bigquery_job_cancel`: Ask a person to approve cancellation of one running job from this client's history.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Credentials (6)

| Setting | Default | What it does |
| --- | --- | --- |
| Delegation chain |  | Service accounts that pass the impersonation along, in order, as the IAM API names them. Usually empty. |
| Service account to impersonate |  | Recommended for stage and prod: calls borrow this service account's token for a few minutes. Grant it roles/bigquery.dataViewer on the datasets and roles/bigquery.jobUser on the project. Empty: calls use the sign-in or key itself. |
| Token lifetime | 900 s | How long a borrowed token of the service account to impersonate lasts. |
| Billed project |  | The project whose API quota the calls use (x-goog-user-project); needs serviceusage.services.use. Empty: the credentials' own. Query costs go to Project. |
| Authentication (Required) | Existing Google sign-in | Existing Google sign-in uses Application Default Credentials (ADC) on this computer, from gcloud auth application-default login. A service account key signs in as that service account. Choices: Existing Google sign-in (ADC), Service account key (JSON) |
| Service account key (Secret) |  | Only if “Authentication” is “Service account key (JSON)” |

Connection (3)

| Setting | Default | What it does |
| --- | --- | --- |
| Datasets |  | The datasets agents may use: dataset or project.dataset, * matching any characters. Empty: every dataset the credentials may read. |
| Location |  | Where the queries run, such as US, EU or europe-west1. Empty: BigQuery chooses from the tables. |
| Project (Required) |  | The Google Cloud project that runs, and pays for, the queries. |

Advanced (1)

| Setting | Default | What it does |
| --- | --- | --- |
| Data per statement | 10240 MB | The most bytes one statement may process (maximumBytesBilled). A dry run refuses a larger one before it runs. |
