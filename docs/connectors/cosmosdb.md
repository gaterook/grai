# Azure Cosmos DB

Databases, containers, SQL queries, items and transactional batches of Azure Cosmos DB for NoSQL. Changes wait for approval.

## What you can ask

- “Which carts have more than ten items?” Runs at once
- “How is the container orders partitioned?” Runs at once
- “Remove the test cart from the container.” Waits for you

## Connect

1. Ask your AI app: **“Connect Azure Cosmos DB through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Azure Cosmos DB**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List Cosmos DB databases `cosmosdb_list_databases`: IDs of the databases agents may use in the account.
- List Cosmos DB containers `cosmosdb_list_containers`: Containers of one database that agents may use, with their partition key paths.
- Describe a Cosmos DB container `cosmosdb_describe_container`: Partition key, indexing policy, default time to live, unique keys and, when the credentials may read it, the throughput of one container.
- Query items with Cosmos DB SQL `cosmosdb_query`: One Cosmos DB SQL SELECT on one container, with @name parameters. Give partitionKey to read one partition; without it the query fans out over every partition, where Cosmos DB's gateway refuses TOP, ORDER BY, OFFSET LIMIT, DISTINCT, GROUP BY and aggregates. Pages with nextCursor and reports the request units used.
- Read one Cosmos DB item `cosmosdb_read_item`: One item by its id and partition key value, with its _etag for a later change.
- Read the Cosmos DB change feed `cosmosdb_change_feed`: List physical partition ranges, then read one range's incremental feed of created and updated items. Continue using nextCursor.

### Waits for you (Changes)

- Change one item `cosmosdb_execute`: One create, upsert, replace, patch or delete of one item in one container. You approve the exact request.
- Change several items of one partition `cosmosdb_batch`: Up to 100 creates, upserts, replaces, patches and deletes of items that share one partition key value, as one transactional batch: every operation commits, or none does. You approve the exact request.
- Create a Cosmos DB container `cosmosdb_create_container`: Create one container with the approved partition key path.
- Delete a Cosmos DB container `cosmosdb_delete_container`: Delete the approved version of a container and its items.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Authentication (6)

| Setting | Default | What it does |
| --- | --- | --- |
| Sign in with (Required) | Account key | Choices: Account key, Microsoft Entra ID (service principal) |
| Account key (Secret) |  | A key of the account's Keys page (Read-only Keys, or Read-write Keys), the Base64 text of 88 characters. Only if “Sign in with” is “Account key” |
| Key | Read-only key | Azure refuses every change made with a read-only key, so agents can't propose any. GRAI can't tell the keys apart without writing: say which one you paste. Choices: Read-only key (recommended), Primary or secondary key (read and write) Only if “Sign in with” is “Account key” |
| Application (client) ID |  | Give the principal Cosmos DB Built-in Data Reader to read, or Data Contributor for approved changes, on the databases or containers agents use: the data-plane roles are the boundary. Only if “Sign in with” is “Microsoft Entra ID (service principal)” |
| Client secret (Secret) |  | The secret's Value, not its Secret ID. Only if “Sign in with” is “Microsoft Entra ID (service principal)” |
| Directory (tenant) ID |  | The tenant of the service principal, or one of its domains such as acme.onmicrosoft.com. Only if “Sign in with” is “Microsoft Entra ID (service principal)” |

Connection (4)

| Setting | Default | What it does |
| --- | --- | --- |
| Containers |  | The containers agents may use: a container ID such as orders (in every allowed database), or database/container such as app/customers; * matches any characters. Empty: every container of the allowed databases. |
| Databases |  | The databases agents may use; * matches any characters, such as audit-*. Empty: every database the credentials may read. |
| Account endpoint (Required) |  | The account's URI from its Keys page: https://\<account>.documents.azure.com (.documents.azure.us in Azure Government,.documents.azure.cn in Azure operated by 21Vianet). |
| Read consistency | The account's default | The consistency of queries and item reads. Cosmos DB refuses a level stronger than the account's default. Choices: The account's default, Session, Consistent prefix, Eventual |

Advanced (3)

| Setting | Default | What it does |
| --- | --- | --- |
| Cross-partition queries | On | Off: every query names its partition key value, so none fans out over every partition and pays for each. |
| Largest change | 2048 KB | The largest body a change sends. Cosmos DB takes up to 2 MB; the endpoint's request size applies too. |
| Pages per query | 5 | The pages of Cosmos DB's answer one call reads at most to fill its limit. |
