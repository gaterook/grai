package catalog

const (
	groupPG     = "PostgreSQL-compatible"
	groupMySQL  = "MySQL-compatible"
	groupMSSQL  = "SQL Server-compatible"
	groupOracle = "Oracle-compatible"
	groupMongo  = "MongoDB-compatible"
	groupRedis  = "Redis-compatible"
	groupCQL    = "Cassandra-compatible"
	groupProm   = "Prometheus-compatible"
)

// CompatibleCategories lists the compatible-service picker categories in UI order.
var CompatibleCategories = []string{
	groupPG, groupMySQL, groupMSSQL, groupOracle, groupMongo, groupRedis, groupCQL, groupProm,
}

func verifyFullPreset(port int) map[string]any {
	conn := map[string]any{"sslMode": "verify-full"}
	if port > 0 {
		conn["port"] = port
	}
	return map[string]any{"connection": conn}
}

func tlsPreset(extra map[string]any) map[string]any {
	conn := map[string]any{"tls": true}
	for k, v := range extra {
		conn[k] = v
	}
	return map[string]any{"connection": conn}
}

// connectorTypes lists all 53 connector types: 49 from GateRook connectors/delivery.json
// plus the 4 gaterook-plugins modules (clickhouse, duckdb, h2, msaccess).
var connectorTypes = []ConnectorType{
	// SQL & Relational Databases
	{Type: "postgres", Module: "sql", Delivery: "bundled", Kind: "built-in", Name: "PostgreSQL", Icon: "database", Group: "Databases",
		Description: "Schemas, tables, views, routines, queries and their plans on PostgreSQL 12 and later. Writes wait for approval."},
	{Type: "mysql", Module: "sql", Delivery: "bundled", Kind: "built-in", Name: "MySQL", Icon: "database", Group: "Databases",
		Description: "MySQL 8 and MariaDB: schemas, tables, views, routines, queries and their plans. Writes wait for approval."},
	{Type: "sqlite", Module: "sql", Delivery: "bundled", Kind: "built-in", Name: "SQLite", Icon: "database", Group: "Databases",
		Description: "Tables, views, triggers, queries and their plans of a SQLite database file on this computer. Writes wait for approval."},
	{Type: "oracle", Module: "sql-oracle", Delivery: "bridge", Kind: "built-in", Name: "Oracle Database", Icon: "database", Group: "Databases",
		Description: "Schemas, tables, views, routines, queries and their plans on Oracle Database 19c and later. Writes wait for approval."},
	{Type: "sqlserver", Module: "sql-sqlserver", Delivery: "bridge", Kind: "built-in", Name: "SQL Server", Icon: "database", Group: "Databases",
		Description: "Microsoft SQL Server: schemas, tables, views, routines, queries and their plans. Writes wait for approval."},
	{Type: "clickhouse", Module: "clickhouse", Delivery: "module", Kind: "built-in", Name: "ClickHouse", Icon: "database", Group: "Databases",
		Description: "Analytics queries with row and time limits. Read only."},
	{Type: "duckdb", Module: "duckdb", Delivery: "module", Kind: "built-in", Name: "DuckDB", Icon: "database", Group: "Databases",
		Description: "A DuckDB database file on this computer: read-only queries with row, memory and time limits; changes wait for approval."},
	{Type: "h2", Module: "h2", Delivery: "module", Kind: "built-in", Name: "H2", Icon: "database", Group: "Databases",
		Description: "An H2 database server: checked read-only queries with row and time limits, always rolled back; changes wait for approval."},
	{Type: "msaccess", Module: "msaccess", Delivery: "module", Kind: "built-in", Name: "Microsoft Access", Icon: "database", Group: "Databases",
		Description: "A Microsoft Access .accdb or .mdb file on this computer: read-only queries with row and time limits; changes wait for approval."},

	// Cloud Data Warehouses & Analytical Engines
	{Type: "athena", Module: "athena", Delivery: "bundled", Kind: "built-in", Name: "Amazon Athena", Icon: "database", Group: "Databases",
		Description: "Data catalogs, databases and SQL reads within a workgroup's limits. Changes wait for approval."},
	{Type: "bigquery", Module: "bigquery", Delivery: "bundled", Kind: "built-in", Name: "Google BigQuery", Icon: "database", Group: "Databases",
		Description: "Datasets, tables, free row previews and dry runs, and GoogleSQL queries with a cost limit. Changes wait for approval."},
	{Type: "databricks", Module: "databricks", Delivery: "bundled", Kind: "built-in", Name: "Databricks SQL", Icon: "database", Group: "Databases",
		Description: "Unity Catalog tables and Databricks SQL queries on a SQL warehouse. Changes wait for approval."},
	{Type: "redshift", Module: "redshift", Delivery: "bundled", Kind: "built-in", Name: "Amazon Redshift", Icon: "database", Group: "Databases",
		Description: "Schemas, tables and SQL queries in read-only transactions on Amazon Redshift. Changes wait for approval."},
	{Type: "snowflake", Module: "snowflake", Delivery: "bundled", Kind: "built-in", Name: "Snowflake", Icon: "database", Group: "Databases",
		Description: "Databases, schemas, tables, query plans and read queries in Snowflake through its SQL API. Changes wait for approval."},
	{Type: "spanner", Module: "spanner", Delivery: "bundled", Kind: "built-in", Name: "Google Cloud Spanner", Icon: "database", Group: "Databases",
		Description: "Tables, query plans and GoogleSQL or PostgreSQL queries in read-only transactions. Changes wait for approval."},
	{Type: "trino", Module: "trino", Delivery: "bundled", Kind: "built-in", Name: "Trino / Presto", Icon: "database", Group: "Databases",
		Description: "Catalogs, schemas and SQL reads checked by Trino's own plan. Changes wait for approval."},

	// NoSQL, Graph, Time-Series, Key-Value
	{Type: "mongodb", Module: "mongodb", Delivery: "bundled", Kind: "built-in", Name: "MongoDB", Icon: "leaf", Group: "Databases",
		Description: "Find, count, aggregate and explain queries; insert, update and delete documents; manage indexes. Changes require approval by default."},
	{Type: "redis", Module: "redis", Delivery: "bundled", Kind: "built-in", Name: "Redis", Icon: "layers", Group: "Databases",
		Description: "Read, write and delete values, scan keys by pattern, publish messages and read server info. Changes require approval by default."},
	{Type: "cassandra", Module: "cassandra", Delivery: "module", Kind: "built-in", Name: "Apache Cassandra", Icon: "database", Group: "Databases",
		Description: "Keyspaces, tables and CQL reads on Apache Cassandra and CQL-compatible services. Changes wait for approval."},
	{Type: "neo4j", Module: "neo4j", Delivery: "module", Kind: "built-in", Name: "Neo4j", Icon: "waypoints", Group: "Databases",
		Description: "Cypher reads in read-only transactions, query plans, the graph's schema and its nodes and paths. Writes wait for approval."},
	{Type: "cosmosdb", Module: "cosmosdb", Delivery: "bundled", Kind: "built-in", Name: "Azure Cosmos DB", Icon: "database", Group: "Databases",
		Description: "Databases, containers, SQL queries, items and transactional batches of Azure Cosmos DB for NoSQL. Changes wait for approval."},
	{Type: "dynamodb", Module: "dynamodb", Delivery: "bundled", Kind: "built-in", Name: "Amazon DynamoDB", Icon: "database", Group: "Databases",
		Description: "Tables, Query, Scan, PartiQL and batch writes on Amazon DynamoDB. Changes wait for approval."},
	{Type: "firestore", Module: "firebase", Delivery: "bundled", Kind: "built-in", Name: "Cloud Firestore", Icon: "database", Group: "Databases",
		Description: "Documents, collections, queries and counts on Cloud Firestore. Changes wait for approval."},
	{Type: "firebase-rtdb", Module: "firebase", Delivery: "bundled", Kind: "built-in", Name: "Firebase Realtime Database", Icon: "database", Group: "Databases",
		Description: "Paths, shallow reads and queries on a Firebase Realtime Database. Changes wait for approval."},
	{Type: "influxdb", Module: "influxdb", Delivery: "bundled", Kind: "built-in", Name: "InfluxDB", Icon: "activity", Group: "Databases",
		Description: "Databases, measurements and SQL or InfluxQL reads of InfluxDB 3, 2.x and 1.x. Writes wait for approval."},

	// Metrics & Alerting
	{Type: "prometheus", Module: "prometheus", Delivery: "bundled", Kind: "built-in", Name: "Prometheus", Icon: "activity", Group: "Databases",
		Description: "PromQL queries, series, labels, targets, rules and alerts of Prometheus-compatible servers. Read only."},
	{Type: "alertmanager", Module: "prometheus", Delivery: "bundled", Kind: "built-in", Name: "Alertmanager", Icon: "bell-ring", Group: "Databases",
		Description: "Alerts, alert groups, silences and status of Prometheus Alertmanager. Reads are read only; creating or expiring a silence waits for approval."},

	// Search & Vector Databases
	{Type: "opensearch", Module: "logs", Delivery: "bundled", Kind: "built-in", Name: "OpenSearch", Icon: "database", Group: "Databases",
		Description: "Query OpenSearch indices, list their fields and values, and use its REST API. Administrative requests require approval by default."},
	{Type: "elasticsearch", Module: "logs", Delivery: "bundled", Kind: "built-in", Name: "Elasticsearch", Icon: "database", Group: "Databases",
		Description: "Query Elasticsearch indices, list their fields and values, and use its REST API. Administrative requests require approval by default."},
	{Type: "pinecone", Module: "search", Delivery: "bundled", Kind: "built-in", Name: "Pinecone", Icon: "scan-search", Group: "Databases",
		Description: "Indexes and records of Pinecone: metadata-filtered fetches, nearest-neighbour search by vector, record or text with integrated embedding. Upserts, deletes and index changes wait for approval."},
	{Type: "qdrant", Module: "search", Delivery: "bundled", Kind: "built-in", Name: "Qdrant", Icon: "scan-search", Group: "Databases",
		Description: "Collections and points of Qdrant and Qdrant Cloud: filtered pages, nearest-neighbour search by vector or point. Upserts, deletes and collection changes wait for approval."},
	{Type: "milvus", Module: "search", Delivery: "bundled", Kind: "built-in", Name: "Milvus", Icon: "scan-search", Group: "Databases",
		Description: "Collections and entities of Milvus and Zilliz Cloud: filtered pages, vector and full-text search. Upserts, deletes and collection changes wait for approval."},
	{Type: "weaviate", Module: "search", Delivery: "bundled", Kind: "built-in", Name: "Weaviate", Icon: "scan-search", Group: "Databases",
		Description: "Collections and objects of Weaviate and Weaviate Cloud: filtered pages, vector, BM25 and hybrid search through GraphQL. Upserts, deletes and collection changes wait for approval."},
	{Type: "chroma", Module: "search", Delivery: "bundled", Kind: "built-in", Name: "Chroma", Icon: "scan-search", Group: "Databases",
		Description: "Collections and records of Chroma and Chroma Cloud: metadata-filtered pages and nearest-neighbour search by embedding or record. Upserts, deletes and collection changes wait for approval."},
	{Type: "algolia", Module: "search", Delivery: "bundled", Kind: "built-in", Name: "Algolia", Icon: "search", Group: "Databases",
		Description: "Indices and records of Algolia: search with filters and facets, records by objectID. Writes and deletes of records, indices and settings wait for approval."},
	{Type: "meilisearch", Module: "search", Delivery: "bundled", Kind: "built-in", Name: "Meilisearch", Icon: "search", Group: "Databases",
		Description: "Indexes and documents of Meilisearch and Meilisearch Cloud: full-text search with filters, facets and sorting. Writes and deletes of documents, indexes and settings wait for approval."},
	{Type: "typesense", Module: "search", Delivery: "bundled", Kind: "built-in", Name: "Typesense", Icon: "search", Group: "Databases",
		Description: "Collections and documents of Typesense and Typesense Cloud: typo-tolerant search with filters, facets and sorting. Writes and deletes of documents, collections and fields wait for approval."},
	{Type: "azure-ai-search", Module: "search", Delivery: "bundled", Kind: "built-in", Name: "Azure AI Search", Icon: "search", Group: "Databases",
		Description: "Indexes and documents of an Azure AI Search service: full-text, filtered and vector search, documents by key. Writes and deletes of documents and indexes, and new fields, wait for approval."},

	// Cloud & Storage
	{Type: "aws", Module: "aws", Delivery: "bundled", Kind: "built-in", Name: "AWS", Icon: "cloud", Group: "Cloud",
		Description: "Resources, statuses, metrics, any AWS API and Lambda invocations, with AssumeRole. Changes wait for approval."},
	{Type: "gcp", Module: "gcp", Delivery: "bundled", Kind: "built-in", Name: "GCP", Icon: "cloud", Group: "Cloud",
		Description: "Resources, metrics, Cloud Logging and any Google Cloud API, with the connection's Google identity. Changes wait for approval."},
	{Type: "azure", Module: "azure", Delivery: "bundled", Kind: "built-in", Name: "Azure", Icon: "cloud", Group: "Cloud",
		Description: "Resources, Resource Manager calls, Azure Monitor, Storage data, Service Bus dead letters and Key Vault expiry, with the connection's Entra ID identity. Changes wait for approval."},
	{Type: "cloudflare", Module: "cloudflare", Delivery: "bundled", Kind: "built-in", Name: "Cloudflare", Icon: "cloud", Group: "Cloud",
		Description: "Zones and DNS records, cache, Workers with their logs and KV, D1 databases, Pages, analytics, tunnels and Logpush jobs of one account, with a scoped API token. Changes wait for approval."},
	{Type: "s3", Module: "s3", Delivery: "bundled", Kind: "built-in", Name: "S3 object storage", Icon: "archive", Group: "Cloud",
		Description: "Buckets and their settings, objects, versions, tags and text reads on Amazon S3 and S3-compatible storage. Writes, tag changes and deletes wait for approval."},

	// Kubernetes
	{Type: "kubernetes", Module: "kubernetes", Delivery: "bundled", Kind: "built-in", Name: "Kubernetes", Icon: "ship-wheel", Group: "Kubernetes",
		Description: "Read resources, events, pod logs, resource usage and rollout history. Restarts, rollbacks, scaling, apply, delete and commands in containers wait for approval."},

	// Logs
	{Type: "logs", Module: "logs", Delivery: "bundled", Kind: "built-in", Name: "Logs", Icon: "scroll-text", Group: "Logs",
		Description: "Search Loki, GCP Cloud Logging, AWS CloudWatch, OpenSearch and Azure Monitor logs, and list their labels, fields and values. OpenSearch includes full REST API access with administration in Approval mode by default."},
	{Type: "gcp-logging", Module: "logs", Delivery: "bundled", Kind: "built-in", Name: "GCP Cloud Logging", Icon: "scroll-text", Group: "Logs",
		Description: "Search Google Cloud logs with native Logs Explorer filters and scoped credentials, and list their log names, labels and values."},
	{Type: "loki", Module: "logs", Delivery: "bundled", Kind: "built-in", Name: "Loki", Icon: "scroll-text", Group: "Logs",
		Description: "Search and tail Loki logs with LogQL and scoped credentials, and list their label names and values."},
	{Type: "cloudwatch", Module: "logs", Delivery: "bundled", Kind: "built-in", Name: "AWS CloudWatch", Icon: "scroll-text", Group: "Logs",
		Description: "Search AWS CloudWatch log groups with Logs Insights or filter patterns, and list their fields and values."},
	{Type: "azure-monitor", Module: "logs", Delivery: "bundled", Kind: "built-in", Name: "Azure Monitor Logs", Icon: "scroll-text", Group: "Logs",
		Description: "Search Log Analytics workspaces and Application Insights with KQL and Entra ID sign-in, and list their tables, columns and values."},
	{Type: "ssh-logs", Module: "ssh", Delivery: "bundled", Kind: "built-in", Name: "SSH log files", Icon: "file-text", Group: "Logs",
		Description: "Read and search selected log files over SSH, within set limits and with secrets masked."},

	// Remote Access
	{Type: "ssh", Module: "ssh", Delivery: "bundled", Kind: "built-in", Name: "SSH", Icon: "terminal", Group: "Remote access",
		Description: "Runbooks with typed parameters, Docker containers and text files on the host. Commands, container actions and file writes need their own permission and approval."},

	// HTTP & MCP
	{Type: "http", Module: "http", Delivery: "bundled", Kind: "built-in", Name: "HTTP API", Icon: "globe", Group: "HTTP and MCP",
		Description: "One base URL with an allowlist. GET reads, and GraphQL queries on the paths you declare; every other request waits for approval."},
	{Type: "mcp-server", Module: "mcp-server", Delivery: "bundled", Kind: "mcp-server", Name: "External MCP server", Icon: "plug", Group: "HTTP and MCP",
		Description: "Put any MCP server behind modes, approvals and audit."},
}

// compatibleServices lists all 71 compatible service cards from compatible-services.ts.
var compatibleServices = []CompatibleService{
	// PostgreSQL protocol (12)
	{ID: "supabase", Type: "postgres", Group: groupPG, Name: "Supabase", Mark: "supabase.svg", Preset: verifyFullPreset(0),
		Description: "Supabase Postgres. Use the direct connection or the session pooler, and paste Supabase's CA certificate for full verification."},
	{ID: "neon", Type: "postgres", Group: groupPG, Name: "Neon", Mark: "neon.svg", Preset: verifyFullPreset(0),
		Description: "Neon serverless Postgres over verified TLS. Use the direct host: the pooled host runs PgBouncer in transaction mode."},
	{ID: "aws-rds", Type: "postgres", Group: groupPG, Name: "Amazon Aurora and RDS for PostgreSQL", Mark: "aws-rds.svg", Search: "aws amazon aurora rds",
		Description: "With a database user and password. For full verification, paste the Amazon RDS CA bundle."},
	{ID: "cloud-sql", Type: "postgres", Group: groupPG, Name: "Cloud SQL for PostgreSQL", Mark: "gcp-cloud-sql.svg", Search: "google gcp",
		Description: "With a database user and password, through the instance's IP and server CA certificate, or the Cloud SQL Auth Proxy on this computer."},
	{ID: "alloydb", Type: "postgres", Group: groupPG, Name: "AlloyDB for PostgreSQL", Mark: "gcp-alloydb.svg", Search: "google gcp",
		Description: "With a database user and password, through the instance's IP and the cluster's CA certificate, or the AlloyDB Auth Proxy on this computer."},
	{ID: "azure", Type: "postgres", Group: groupPG, Name: "Azure Database for PostgreSQL", Mark: "azure-postgresql.svg", Preset: verifyFullPreset(0), Search: "microsoft flexible server",
		Description: "Flexible server with a database user and password over verified TLS."},
	{ID: "timescale", Type: "postgres", Group: groupPG, Name: "TimescaleDB", Mark: "timescale.svg", Search: "tiger data cloud time series",
		Description: "TimescaleDB and Tiger Cloud: hypertables read as tables and continuous aggregates as views."},
	{ID: "postgis", Type: "postgres", Group: groupPG, Name: "PostGIS", Mark: "postgis.svg", Search: "spatial geometry geography gis",
		Preset: map[string]any{"advanced": map[string]any{"allowedFunctions": []string{"st_asgeojson", "st_astext", "st_area", "st_contains", "st_distance", "st_dwithin", "st_intersects", "st_length", "st_srid", "st_within", "st_x", "st_y"}}},
		Description: "PostgreSQL with PostGIS. The read-only spatial functions agents may call are listed under Advanced; add more there."},
	{ID: "cockroachdb", Type: "postgres", Group: groupPG, Name: "CockroachDB", Mark: "cockroachdb.svg", Preset: verifyFullPreset(26257), Search: "cockroach labs",
		Description: "Port 26257 with the cluster's CA certificate. CockroachDB implements only part of PostgreSQL's catalogs and functions."},
	{ID: "yugabytedb", Type: "postgres", Group: groupPG, Name: "YugabyteDB", Mark: "yugabytedb.svg", Preset: map[string]any{"connection": map[string]any{"port": 5433}}, Search: "ysql yugabyte aeon",
		Description: "YugabyteDB's YSQL API, on port 5433 by default."},
	{ID: "edb", Type: "postgres", Group: groupPG, Name: "EDB Postgres", Mark: "edb.png", Search: "enterprisedb advanced server biganimal",
		Description: "EDB Postgres Advanced Server and EDB Postgres AI."},
	{ID: "greenplum", Type: "postgres", Group: groupPG, Name: "Greenplum", Mark: "greenplum.png", Search: "mpp warehouse",
		Description: "Greenplum's PostgreSQL interface; Greenplum 7 builds on PostgreSQL 12."},

	// MySQL protocol (13)
	{ID: "mariadb", Type: "mysql", Group: groupMySQL, Name: "MariaDB", Mark: "mariadb.svg", Search: "skysql",
		Description: "MariaDB Server and MariaDB Cloud through the MySQL connector."},
	{ID: "aws-rds", Type: "mysql", Group: groupMySQL, Name: "Amazon Aurora and RDS for MySQL", Mark: "aws-rds.svg", Search: "aws amazon aurora rds",
		Description: "With a database user and password. For full verification, paste the Amazon RDS CA bundle."},
	{ID: "cloud-sql", Type: "mysql", Group: groupMySQL, Name: "Cloud SQL for MySQL", Mark: "gcp-cloud-sql.svg", Search: "google gcp",
		Description: "With a database user and password, through the instance's IP and server CA certificate, or the Cloud SQL Auth Proxy on this computer."},
	{ID: "azure", Type: "mysql", Group: groupMySQL, Name: "Azure Database for MySQL", Mark: "azure-mysql.svg", Search: "microsoft flexible server", Preset: verifyFullPreset(0),
		Description: "Flexible server with a database user and password over verified TLS."},
	{ID: "planetscale", Type: "mysql", Group: groupMySQL, Name: "PlanetScale", Mark: "planetscale.svg", Preset: verifyFullPreset(0), Search: "vitess",
		Description: "PlanetScale's MySQL endpoint over verified TLS, with a branch's user and password."},
	{ID: "vitess", Type: "mysql", Group: groupMySQL, Name: "Vitess", Mark: "vitess.svg", Search: "vtgate",
		Description: "Vitess through vtgate's MySQL port."},
	{ID: "tidb", Type: "mysql", Group: groupMySQL, Name: "TiDB", Mark: "tidb.svg", Preset: map[string]any{"connection": map[string]any{"port": 4000}}, Search: "pingcap tidb cloud",
		Description: "TiDB and TiDB Cloud, on port 4000 by default."},
	{ID: "singlestore", Type: "mysql", Group: groupMySQL, Name: "SingleStore", Mark: "singlestore.png", Search: "memsql helios",
		Description: "SingleStore Helios and self-managed SingleStore through the MySQL protocol."},
	{ID: "percona", Type: "mysql", Group: groupMySQL, Name: "Percona Server for MySQL", Mark: "percona.svg",
		Description: "Percona Server for MySQL and Percona XtraDB Cluster."},
	{ID: "oceanbase", Type: "mysql", Group: groupMySQL, Name: "OceanBase", Mark: "oceanbase.svg", Preset: map[string]any{"connection": map[string]any{"port": 2881}},
		Description: "OceanBase in MySQL mode, on port 2881 by default."},
	{ID: "polardb", Type: "mysql", Group: groupMySQL, Name: "PolarDB for MySQL", Mark: "polardb.png", Search: "alibaba cloud",
		Description: "Alibaba Cloud's PolarDB for MySQL."},
	{ID: "starrocks", Type: "mysql", Group: groupMySQL, Name: "StarRocks", Mark: "starrocks.svg", Preset: map[string]any{"connection": map[string]any{"port": 9030}}, Search: "celerdata",
		Description: "StarRocks through the frontend's MySQL port, 9030 by default."},
	{ID: "doris", Type: "mysql", Group: groupMySQL, Name: "Apache Doris", Mark: "doris.svg", Preset: map[string]any{"connection": map[string]any{"port": 9030}}, Search: "velodb selectdb",
		Description: "Apache Doris through the frontend's MySQL port, 9030 by default."},

	// SQL Server & Oracle (5)
	{ID: "azure-sql", Type: "sqlserver", Group: groupMSSQL, Name: "Azure SQL Database", Mark: "azure-sql.svg", Search: "microsoft mssql",
		Description: "With SQL authentication over verified TLS; Microsoft Entra sign-in is not supported."},
	{ID: "azure-sql-mi", Type: "sqlserver", Group: groupMSSQL, Name: "Azure SQL Managed Instance", Mark: "azure-sql-mi.svg", Search: "microsoft mssql",
		Description: "With SQL authentication over verified TLS; Microsoft Entra sign-in is not supported."},
	{ID: "aws-rds", Type: "sqlserver", Group: groupMSSQL, Name: "Amazon RDS for SQL Server", Mark: "aws-rds.svg", Search: "aws amazon mssql",
		Description: "With SQL authentication. For full verification, paste the Amazon RDS CA bundle."},
	{ID: "aws-rds", Type: "oracle", Group: groupOracle, Name: "Amazon RDS for Oracle", Mark: "aws-rds.svg", Search: "aws amazon",
		Description: "With a database user and password. For full verification, paste the Amazon RDS CA bundle."},
	{ID: "autonomous", Type: "oracle", Group: groupOracle, Name: "Oracle Autonomous Database", Mark: "oracle.svg", Search: "adb atp adw oci",
		Preset: map[string]any{"connection": map[string]any{"port": 1522, "sslMode": "verify-full"}},
		Description: "Over TLS without a wallet: allow TLS connections without mutual TLS on the database first."},

	// MongoDB protocol (6)
	{ID: "atlas", Type: "mongodb", Group: groupMongo, Name: "MongoDB Atlas", Mark: "mongodb.svg", Preset: tlsPreset(map[string]any{"mode": "uri"}),
		Description: "With the cluster's mongodb+srv:// connection string and a database user."},
	{ID: "documentdb", Type: "mongodb", Group: groupMongo, Name: "Amazon DocumentDB", Mark: "aws-documentdb.svg", Preset: tlsPreset(nil), Search: "aws amazon",
		Description: "Over TLS with the Amazon RDS CA bundle. It supports only part of MongoDB's aggregation stages and operators."},
	{ID: "cosmosdb", Type: "mongodb", Group: groupMongo, Name: "Azure Cosmos DB for MongoDB", Mark: "cosmosdb.svg", Preset: tlsPreset(nil), Search: "microsoft ru vcore",
		Description: "RU and vCore accounts over TLS. They support only part of MongoDB's aggregation stages and operators."},
	{ID: "ferretdb", Type: "mongodb", Group: groupMongo, Name: "FerretDB",
		Description: "FerretDB's MongoDB API on PostgreSQL."},
	{ID: "percona", Type: "mongodb", Group: groupMongo, Name: "Percona Server for MongoDB", Mark: "percona.svg",
		Description: "Percona Server for MongoDB."},
	{ID: "firestore", Type: "mongodb", Group: groupMongo, Name: "Firestore with MongoDB compatibility", Mark: "firestore.svg", Preset: tlsPreset(map[string]any{"mode": "uri"}), Search: "google gcp firebase",
		Description: "With the database's connection string and its credentials."},

	// RESP / Redis protocol (8)
	{ID: "valkey", Type: "redis", Group: groupRedis, Name: "Valkey", Mark: "valkey.svg",
		Description: "Valkey through the Redis connector, which detects it."},
	{ID: "elasticache", Type: "redis", Group: groupRedis, Name: "Amazon ElastiCache and MemoryDB", Mark: "aws-elasticache.svg", Preset: tlsPreset(nil), Search: "aws amazon memorydb",
		Description: "With in-transit encryption and an AUTH token or an ACL user; IAM sign-in is not supported."},
	{ID: "memorystore", Type: "redis", Group: groupRedis, Name: "Memorystore for Redis and Valkey", Mark: "gcp-memorystore.svg", Preset: tlsPreset(nil), Search: "google gcp",
		Description: "In-transit encryption needs the instance's CA certificate; IAM sign-in is not supported."},
	{ID: "azure", Type: "redis", Group: groupRedis, Name: "Azure Cache for Redis", Mark: "azure-cache-redis.svg", Preset: tlsPreset(map[string]any{"port": 6380}), Search: "microsoft azure managed redis",
		Description: "Over TLS with an access key: port 6380, or 10000 for Azure Managed Redis."},
	{ID: "upstash", Type: "redis", Group: groupRedis, Name: "Upstash", Mark: "upstash.svg",
		Preset: map[string]any{"connection": map[string]any{"tls": true}, "credentials": map[string]any{"user": "default"}},
		Description: "Over TLS with the database's default user and password."},
	{ID: "dragonfly", Type: "redis", Group: groupRedis, Name: "Dragonfly", Mark: "dragonfly.svg", Search: "dragonflydb",
		Description: "Dragonfly's Redis API."},
	{ID: "keydb", Type: "redis", Group: groupRedis, Name: "KeyDB",
		Description: "KeyDB's Redis API."},
	{ID: "garnet", Type: "redis", Group: groupRedis, Name: "Garnet", Mark: "garnet.png", Search: "microsoft",
		Description: "Microsoft Garnet's RESP API, which implements part of Redis's commands."},

	// CQL / Cassandra protocol (3)
	{ID: "scylladb", Type: "cassandra", Group: groupCQL, Name: "ScyllaDB", Mark: "scylladb.svg", Search: "scylla cloud",
		Description: "ScyllaDB and ScyllaDB Cloud through CQL."},
	{ID: "keyspaces", Type: "cassandra", Group: groupCQL, Name: "Amazon Keyspaces", Mark: "aws-keyspaces.svg", Preset: map[string]any{"tls": true}, Search: "aws amazon",
		Description: "Over TLS on port 9142 with service-specific credentials."},
	{ID: "azure", Type: "cassandra", Group: groupCQL, Name: "Azure Managed Instance for Apache Cassandra", Mark: "azure-cassandra.svg", Preset: map[string]any{"tls": true}, Search: "microsoft",
		Description: "Over TLS with a database user and password."},

	// Prometheus HTTP API (5)
	{ID: "thanos", Type: "prometheus", Group: groupProm, Name: "Thanos", Mark: "thanos.svg",
		Description: "Thanos Query's Prometheus API."},
	{ID: "mimir", Type: "prometheus", Group: groupProm, Name: "Grafana Mimir", Mark: "mimir.svg",
		Description: "Set the tenant when the cluster serves several."},
	{ID: "cortex", Type: "prometheus", Group: groupProm, Name: "Cortex", Mark: "cortex.svg",
		Description: "Set the tenant when the cluster serves several."},
	{ID: "victoriametrics", Type: "prometheus", Group: groupProm, Name: "VictoriaMetrics", Mark: "victoriametrics.png", Search: "vmselect",
		Description: "VictoriaMetrics' Prometheus API."},
	{ID: "grafana-cloud", Type: "prometheus", Group: groupProm, Name: "Grafana Cloud Metrics", Mark: "grafana.svg", Preset: map[string]any{"auth": map[string]any{"mode": "basic"}},
		Description: "With the stack's instance ID and an access policy token."},

	// Next to their base type (19)
	{ID: "pocketbase", Type: "sqlite", Name: "PocketBase", Search: "pb_data backend",
		Description: "Choose pb_data/data.db in PocketBase's folder. Approved changes skip PocketBase's API rules, hooks and realtime events."},
	{ID: "starburst", Type: "trino", Name: "Starburst", Mark: "starburst.svg", Search: "galaxy enterprise",
		Description: "Starburst Galaxy and Starburst Enterprise through the Trino connector."},
	{ID: "azure", Type: "databricks", Name: "Azure Databricks", Mark: "azure-databricks.svg", Search: "microsoft",
		Description: "Azure Databricks workspaces and their SQL warehouses."},
	{ID: "aws", Type: "opensearch", Name: "Amazon OpenSearch Service", Mark: "aws-opensearch.svg", Search: "aws amazon",
		Description: "With fine-grained access control and an internal user and password."},
	{ID: "cloud", Type: "elasticsearch", Name: "Elastic Cloud", Mark: "elasticsearch.svg", Search: "elastic",
		Description: "Elastic Cloud deployments and serverless projects with an API key."},
	{ID: "aura", Type: "neo4j", Name: "Neo4j AuraDB", Mark: "neo4j.svg",
		Description: "With neo4j+s:// and the instance's credentials."},
	{ID: "cloud", Type: "influxdb", Name: "InfluxDB Cloud", Mark: "influxdb.svg",
		Description: "InfluxDB Cloud with an API token."},
	{ID: "zilliz", Type: "milvus", Name: "Zilliz Cloud", Mark: "zilliz.png", Search: "managed serverless dedicated",
		Preset: map[string]any{"auth": map[string]any{"method": "token"}},
		Description: "Zilliz Cloud's managed Milvus: the cluster's public endpoint and an API key."},
	{ID: "cloud", Type: "qdrant", Name: "Qdrant Cloud", Mark: "qdrant.svg", Search: "managed",
		Preset: map[string]any{"auth": map[string]any{"method": "apiKey"}},
		Description: "A cluster's URL with port 6333 and a database API key; a read-only key for agents that only search."},
	{ID: "cloud", Type: "weaviate", Name: "Weaviate Cloud", Mark: "weaviate.svg", Search: "managed serverless wcd",
		Preset: map[string]any{"auth": map[string]any{"method": "apiKey"}},
		Description: "A cluster's REST endpoint and an API key."},
	{ID: "cloud", Type: "chroma", Name: "Chroma Cloud", Mark: "chroma.svg", Search: "managed trychroma",
		Preset: map[string]any{"url": "https://api.trychroma.com", "auth": map[string]any{"method": "token"}},
		Description: "An API key, your tenant's id and the database's name."},
	{ID: "cloud", Type: "meilisearch", Name: "Meilisearch Cloud", Mark: "meilisearch.svg", Search: "managed",
		Preset: map[string]any{"auth": map[string]any{"method": "apiKey"}},
		Description: "A project's URL and a search key."},
	{ID: "cloud", Type: "typesense", Name: "Typesense Cloud", Mark: "typesense.png", Search: "managed",
		Description: "A cluster's load-balanced endpoint and a key with documents:search."},
	{ID: "grafana-cloud", Type: "loki", Name: "Grafana Cloud Logs", Mark: "grafana.svg",
		Description: "With the stack's user ID and an access policy token."},
	{ID: "eks", Type: "kubernetes", Name: "Amazon EKS", Mark: "aws-eks.svg", Search: "aws amazon",
		Description: "A cluster from your kubeconfig; its aws CLI sign-in runs once you trust the command."},
	{ID: "gke", Type: "kubernetes", Name: "Google Kubernetes Engine", Mark: "gcp-gke.svg", Search: "google gcp gke",
		Description: "A cluster from your kubeconfig; its gke-gcloud-auth-plugin sign-in runs once you trust the command."},
	{ID: "aks", Type: "kubernetes", Name: "Azure Kubernetes Service", Mark: "azure-aks.svg", Search: "microsoft aks",
		Description: "A cluster from your kubeconfig; its kubelogin sign-in runs once you trust the command."},
	{ID: "openshift", Type: "kubernetes", Name: "Red Hat OpenShift", Search: "okd",
		Description: "A cluster from your kubeconfig, with a service account token or oc login."},
	{ID: "k3s", Type: "kubernetes", Name: "k3s", Mark: "k3s.svg", Search: "rancher k3d",
		Description: "A k3s cluster from its kubeconfig."},
}
