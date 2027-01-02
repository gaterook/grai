# Apache Cassandra

Keyspaces, tables and CQL reads on Apache Cassandra and CQL-compatible services. Changes wait for approval.

## What you can ask

- “What is the partition key of the table readings?” Runs at once
- “What did sensor 17 send today?” Runs at once
- “Delete the readings of sensor 17 from yesterday.” Waits for you

## Connect

1. Ask your AI app: **“Connect Apache Cassandra through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Apache Cassandra**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List Cassandra keyspaces and tables `cassandra_list_keyspaces`: Keyspaces agents may use, with their replication, tables and materialized views, from system_schema.
- Describe a Cassandra table `cassandra_describe_table`: Columns of one table or view with their kinds (partition key, clustering, static, regular), types and clustering order, its secondary indexes and views, default TTL and compaction.
- Run a CQL SELECT `cassandra_query`: One CQL SELECT with ? or:name values, at the connection's read consistency. Pages with nextCursor. A person approves each request to record a server-side trace. ALLOW FILTERING scans the cluster and is refused unless a dev connection allows it.
- Inspect Cassandra cluster `cassandra_cluster`: Known node states and schema versions. Supply a permitted table for the coordinator's size estimates.

### Waits for you (Changes)

- Change Cassandra data or schema `cassandra_execute`: One INSERT, UPDATE, DELETE or TRUNCATE, or CREATE, ALTER or DROP of a table, index, type or materialized view. You approve the exact statement and its values; it runs once, never retried.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (6)

| Setting | Default | What it does |
| --- | --- | --- |
| Read consistency | LOCAL_ONE: one replica of the local data center answers | Changes always write at LOCAL_QUORUM, and lightweight transactions use LOCAL_SERIAL. Choices: LOCAL_ONE: one replica of the local data center answers, LOCAL_QUORUM: most replicas of the local data center answer |
| Contact points (Required) |  | host:port of one or more nodes; the driver finds the others. Without a port: 9042. Amazon Keyspaces listens on 9142. |
| Keyspace |  | The keyspace of statements that name none, as Cassandra stores it: lower case unless it was created with quotes. Empty: statements name their keyspace. |
| Keyspaces |  | The keyspaces agents may use; * matches any characters, such as shop_*. Empty: every keyspace but Cassandra's own system keyspaces. |
| Local data center (Required) |  | The data center whose nodes serve every request, as nodetool status names it; found from the contact points once the form can sign in. Amazon Keyspaces: the region, such as eu-central-1. |
| Connection type | Auto | Auto uses TLS when the nodes speak it and connects without TLS only when they don't, checked before signing in. TLS goes to every node. Without TLS, the password and the data cross the network in clear; outside dev the test warns. Choices: Auto, TLS, Without TLS |

Credentials (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Password (Secret) |  | Empty: GRAI connects without signing in. |
| User |  | The role GRAI signs in as. Use one that can only read wherever agents only read: the test below shows what it may do. |

Advanced (7)

| Setting | Default | What it does |
| --- | --- | --- |
| Allow ALLOW FILTERING | Off | Dev only: reads may end with ALLOW FILTERING, which scans partitions, possibly the whole cluster. |
| Connect timeout | 5 s |  |
| Connections per node | 1 connections |  |
| Statement timeout |  | Reads stop after this long. Empty: the environment policy's statement timeout. |
| CA certificate (PEM) |  | Only for a private CA. Empty: the system trust store. |
| TLS server name |  | The name every node's certificate must carry, also sent as SNI. Empty: each node's own address. Amazon Keyspaces: its endpoint's name. |
| TLS verification | Verify the CA and host name | Verifying the CA only needs the cluster's own CA certificate below. Choices: Verify the CA and host name, Verify the CA only |

## Also works with

- **ScyllaDB** ScyllaDB and ScyllaDB Cloud through CQL.
- **Amazon Keyspaces** Over TLS on port 9142 with service-specific credentials.
- **Azure Managed Instance for Apache Cassandra** Over TLS with a database user and password.
