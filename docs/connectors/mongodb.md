# MongoDB

Find, count, aggregate and explain queries; insert, update and delete documents; manage indexes. Changes require approval by default.

## What you can ask

- “Which open tickets are older than a week?” Runs at once
- “How many sign-ups were there per country?” Runs at once
- “Create an index for the search by email.” Waits for you

## Connect

1. Ask your AI app: **“Connect MongoDB through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **MongoDB**, or paste a connection string that starts with `mongodb://`. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- Find documents `mongo_find`: Find documents with a filter and a projection.
- Run an aggregation pipeline `mongo_aggregate`: Run an aggregation pipeline. $out and $merge are refused.
- Count documents `mongo_count`: Count the documents matching a filter, or estimate the whole collection's count from its metadata with estimate.
- Explain a query `mongo_explain`: Show MongoDB's query plan for a find (filter, projection, sort, skip, limit) or an aggregation (pipeline), as mongo_find and mongo_aggregate would run it, with the same checks. verbosity queryPlanner, the default, only plans and runs nothing; executionStats runs the query within the time limit and reports the documents and keys it examined.
- Inspect collection storage `mongo_collection_stats`: Document count, storage bytes and index bytes for one permitted collection.
- Inspect database storage `mongo_database_stats`: Sum document counts and storage and index bytes over visible permitted collections in this database, within the call's deadline and limits.

### Waits for you (Changes)

- Insert documents `mongo_insert`: Insert 1 to 1,000 documents in one ordered request. Requires approval by default. Documents without _id get a new ObjectId; a duplicate key or a validation error stops the insert at that document.
- Update one document `mongo_update`: Update the first document matching a filter. Supports update operators or an update pipeline; upsert is optional.
- Update matching documents `mongo_update_many`: Update all documents matching a filter. The read document limit does not cap updates. Supports update operators or an update pipeline; upsert is optional.
- Delete one document `mongo_delete`: Delete the first document matching a filter. Requires approval by default.
- Delete matching documents `mongo_delete_many`: Delete every document matching a filter; the filter {} deletes all documents of the collection. Requires approval by default. The read document limit does not cap deletes.
- Create an index `mongo_create_index`: Create an index from keys (1, -1, "text", "hashed" or "2dsphere" per field) with an optional name, unique, sparse, expireAfterSeconds and partialFilterExpression. Requires approval by default. Building an index on a large collection takes time and server resources.
- Drop an index `mongo_drop_index`: Drop one index of a collection by its name; the _id index can't be dropped. Requires approval by default.
- Create a collection `mongo_create_collection`: Create a normal collection with an optional JSON Schema validator, or a time-series collection. Requires approval by default.
- Rename a collection `mongo_rename_collection`: Rename the exact reviewed collection within its database. The destination must be allowed and unused. Requires approval by default.
- Drop a collection `mongo_drop_collection`: Drop a collection with all its documents and indexes; system collections are refused. Requires approval by default.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (3)

| Setting | Default | What it does |
| --- | --- | --- |
| Databases |  | Only these databases are available to agents. Existing collection restrictions still apply. |
| Connect using | Host and port | Choices: Host and port, Connection string |
| Connection type | Auto | Auto uses TLS when the server speaks it and an unencrypted connection only when it doesn't, checked before signing in. TLS verifies the certificate and host name. Explicit connection-string TLS settings still apply. Choices: Auto, Without TLS, TLS |

Credentials (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Password (Secret) |  |  |
| User |  | A user with the read role only. The test below shows what it may do. |

Advanced (9)

| Setting | Default | What it does |
| --- | --- | --- |
| Query time limit |  | Empty: the environment policy. |
| Collections the agent may read |  | orders.* or orders.orders. Empty: every database the user can read, except admin, local, config and system.* collections. |
| Pool size | 2 connections |  |
| Server selection timeout | 5 s |  |
| Skip the host name check | Off |  |
| CA certificate (PEM) |  | Only for a private CA. Empty: the system trust store. |
| Read preference | primary | secondaryPreferred keeps agent reads off the primary. Choices: primary, primaryPreferred, secondary, secondaryPreferred, nearest |
| Auth database | admin |  |
| Mechanism | auto | Choices: auto, SCRAM-SHA-256, SCRAM-SHA-1, none |

A server that only an SSH server can reach works too: fill in **SSH tunnel** in the form.

## Also works with

- **MongoDB Atlas** With the cluster's mongodb+srv:// connection string and a database user.
- **Amazon DocumentDB** Over TLS with the Amazon RDS CA bundle. It supports only part of MongoDB's aggregation stages and operators.
- **Azure Cosmos DB for MongoDB** RU and vCore accounts over TLS. They support only part of MongoDB's aggregation stages and operators.
- **FerretDB** FerretDB's MongoDB API on PostgreSQL.
- **Percona Server for MongoDB** Percona Server for MongoDB.
- **Firestore with MongoDB compatibility** With the database's connection string and its credentials.
