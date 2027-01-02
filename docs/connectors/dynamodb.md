# Amazon DynamoDB

Tables, Query, Scan, PartiQL and batch writes on Amazon DynamoDB. Changes wait for approval.

## What you can ask

- “Show the last orders of customer 1207.” Runs at once
- “How big is the table sessions, and which indexes does it have?” Runs at once
- “Let sessions expire by the field expiresAt.” Waits for you

## Connect

1. Ask your AI app: **“Connect Amazon DynamoDB through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Amazon DynamoDB**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List DynamoDB tables `dynamodb_list_tables`: Names of the tables agents may use in the connection's region.
- Describe a DynamoDB table `dynamodb_describe_table`: Key schema, secondary indexes, item count, size, billing mode, stream and TTL of one table.
- Query items by key `dynamodb_query`: Items of one partition key value, optionally narrowed by sort key, filter and projection; a table or a secondary index. Pages with nextCursor.
- Scan a table `dynamodb_scan`: Reads items of a whole table or index with an optional filter: it uses read capacity for every item it reads. Prefer dynamodb_query when you know the key.
- Run a PartiQL SELECT `dynamodb_partiql`: One PartiQL SELECT with ? parameters. Without a key condition DynamoDB scans the table.
- Read DynamoDB stream records `dynamodb_stream_records`: List the shards of a visible table, or read records from one shard.

### Waits for you (Changes)

- Change items `dynamodb_execute`: One PartiQL INSERT, UPDATE or DELETE. You approve the exact statement.
- Write several items `dynamodb_batch_write`: Puts and deletes of items of one table in one request: up to 25 in one BatchWriteItem, where DynamoDB may leave some unprocessed, or with mode transaction up to 100 in one TransactWriteItems, all or nothing, with optional conditions. You approve the exact request.
- Create a test table `dynamodb_create_table`: Create an on-demand DynamoDB test table with one partition key.
- Delete a test table `dynamodb_delete_table`: Permanently delete an explicitly configured test table and its data.
- Change table TTL `dynamodb_update_ttl`: Enable or disable expiration of items using a timestamp attribute.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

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

Connection (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Region (Required) |  | The AWS region of the tables. |
| Tables |  | The tables agents may use; * matches any characters, such as orders-*. Empty: every table the credentials may read. |

Advanced (3)

| Setting | Default | What it does |
| --- | --- | --- |
| Strongly consistent reads | Off | Query and Scan read the latest data at twice the read capacity. A call may still ask for either. |
| Local endpoint |  | Dev connections only: DynamoDB Local or LocalStack on this computer, such as http://localhost:8000 (LocalStack: http://localhost:4566). Requests go there instead of AWS, still signed, and STS isn't asked, so no role. Only you set it: an AI import can't. |
| Test tables |  | Exact disposable table names a dev connection may create or permanently delete after approval. The Tables filter also applies. |
