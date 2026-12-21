import {
  createLogoBadge,
  createTransport,
  encryptSecretEnvelope,
  fallbackIconUrlForType,
  isNonEmptyString,
  isRecord,
  pickIconSrc,
} from './transport.js';
import {
  applyEnvDefaultsToMap,
  compileFormSchemaFields,
  createDatabasePicker,
  createFileBrowser,
  createProjectPicker,
  createSuggestionController,
  getDiscoveryOwnedPointers,
  isSchemaSecretField,
  parseConnectionString,
  connectionUrlPlaceholder,
  supportsConnectionUrlPaste,
  pointerOfPath,
  proposeConnectionNameDetail,
  slugifyName,
  validateConnectionName,
  validateSchemaFields,
} from './form-helpers.js';

// ── Complete 53 Base Connector Types + 71 Compatible Service Cards (124 total) ──

const PG = 'PostgreSQL-compatible';
const MYSQL = 'MySQL-compatible';
const MSSQL = 'SQL Server-compatible';
const ORACLE = 'Oracle-compatible';
const MONGO = 'MongoDB-compatible';
const REDIS = 'Redis-compatible';
const CQL = 'Cassandra-compatible';
const PROM = 'Prometheus-compatible';

export const CONNECTOR_CATEGORIES = Object.freeze([
  'SQL databases',
  'NoSQL databases',
  'Data warehouses',
  'Vector databases',
  'Search engines',
  'Metrics and time series',
  'Logs',
  'Remote access',
  'Kubernetes',
  'Cloud',
  'HTTP and APIs',
  PG,
  MYSQL,
  MSSQL,
  ORACLE,
  MONGO,
  REDIS,
  CQL,
  PROM,
]);

export const BUILTIN_CONNECTOR_TYPES = Object.freeze([
  // SQL databases (9)
  { type: 'postgres', name: 'PostgreSQL', category: 'SQL databases', aliases: 'postgresql pg psql sql', description: 'PostgreSQL relational database with SQL classification and approval gating.' },
  { type: 'mysql', name: 'MySQL', category: 'SQL databases', aliases: 'sql', description: 'MySQL relational database over JDBC/TLS.' },
  { type: 'sqlite', name: 'SQLite', category: 'SQL databases', aliases: 'file sql', description: 'Local SQLite database file.' },
  { type: 'oracle', name: 'Oracle Database', category: 'SQL databases', aliases: 'plsql sql', description: 'Oracle Database over JDBC.' },
  { type: 'sqlserver', name: 'SQL Server', category: 'SQL databases', aliases: 'mssql microsoft t-sql sql', description: 'Microsoft SQL Server database.' },
  { type: 'spanner', name: 'Google Cloud Spanner', category: 'SQL databases', aliases: 'google gcp cloud googlesql distributed sql', description: 'Google Cloud Spanner distributed SQL database.' },
  { type: 'duckdb', name: 'DuckDB', category: 'SQL databases', aliases: 'parquet csv file olap sql', description: 'Embedded analytical SQL database and Parquet/CSV reader.' },
  { type: 'h2', name: 'H2 Database', category: 'SQL databases', aliases: 'h2database java jdbc sql', description: 'H2 embedded or server SQL database.' },
  { type: 'msaccess', name: 'Microsoft Access', category: 'SQL databases', aliases: 'access accdb mdb microsoft jet ace file sql', description: 'Microsoft Access .accdb/.mdb database file.' },

  // NoSQL databases (8)
  { type: 'mongodb', name: 'MongoDB', category: 'NoSQL databases', aliases: 'mongo document nosql', description: 'MongoDB document database.' },
  { type: 'redis', name: 'Redis', category: 'NoSQL databases', aliases: 'cache key-value resp nosql', description: 'Redis in-memory key-value store.' },
  { type: 'dynamodb', name: 'Amazon DynamoDB', category: 'NoSQL databases', aliases: 'aws amazon key-value document partiql nosql', description: 'AWS DynamoDB managed NoSQL tables.' },
  { type: 'firestore', name: 'Cloud Firestore', category: 'NoSQL databases', aliases: 'firebase google gcp document nosql', description: 'Google Cloud Firestore document collections.' },
  { type: 'firebase-rtdb', name: 'Firebase Realtime Database', category: 'NoSQL databases', aliases: 'firebase realtime google gcp nosql', description: 'Firebase Realtime JSON database.' },
  { type: 'cosmosdb', name: 'Azure Cosmos DB', category: 'NoSQL databases', aliases: 'azure microsoft cosmos document nosql', description: 'Azure Cosmos DB NoSQL API.' },
  { type: 'cassandra', name: 'Apache Cassandra', category: 'NoSQL databases', aliases: 'cql wide-column nosql', description: 'Apache Cassandra wide-column database via CQL.' },
  { type: 'neo4j', name: 'Neo4j', category: 'NoSQL databases', aliases: 'graph cypher nosql', description: 'Neo4j property graph database via Cypher.' },

  // Data warehouses (7)
  { type: 'bigquery', name: 'Google BigQuery', category: 'Data warehouses', aliases: 'google gcp warehouse analytics sql', description: 'Google Cloud BigQuery serverless data warehouse.' },
  { type: 'snowflake', name: 'Snowflake', category: 'Data warehouses', aliases: 'warehouse analytics sql', description: 'Snowflake cloud data warehouse.' },
  { type: 'redshift', name: 'Amazon Redshift', category: 'Data warehouses', aliases: 'aws amazon warehouse sql', description: 'Amazon Redshift data warehouse.' },
  { type: 'databricks', name: 'Databricks', category: 'Data warehouses', aliases: 'spark lakehouse unity catalog warehouse sql', description: 'Databricks SQL warehouses and Unity Catalog.' },
  { type: 'trino', name: 'Trino', category: 'Data warehouses', aliases: 'presto lakehouse sql', description: 'Trino distributed SQL query engine.' },
  { type: 'athena', name: 'Amazon Athena', category: 'Data warehouses', aliases: 'aws amazon s3 glue sql', description: 'Amazon Athena serverless SQL over S3.' },
  { type: 'clickhouse', name: 'ClickHouse', category: 'Data warehouses', aliases: 'olap analytics sql', description: 'ClickHouse columnar analytical database.' },

  // Vector databases (5)
  { type: 'pinecone', name: 'Pinecone', category: 'Vector databases', aliases: 'vector embeddings semantic similarity rag', description: 'Pinecone managed vector index.' },
  { type: 'qdrant', name: 'Qdrant', category: 'Vector databases', aliases: 'vector embeddings semantic similarity rag', description: 'Qdrant vector search engine.' },
  { type: 'milvus', name: 'Milvus', category: 'Vector databases', aliases: 'vector embeddings semantic similarity rag', description: 'Milvus cloud-native vector database.' },
  { type: 'weaviate', name: 'Weaviate', category: 'Vector databases', aliases: 'vector embeddings semantic similarity hybrid graphql rag', description: 'Weaviate vector and hybrid search database.' },
  { type: 'chroma', name: 'Chroma', category: 'Vector databases', aliases: 'chromadb vector embeddings semantic similarity rag', description: 'Chroma AI-native embedding database.' },

  // Search engines (6)
  { type: 'opensearch', name: 'OpenSearch', category: 'Search engines', aliases: 'search lucene logs', description: 'OpenSearch search and analytics cluster.' },
  { type: 'elasticsearch', name: 'Elasticsearch', category: 'Search engines', aliases: 'elastic search lucene', description: 'Elasticsearch search and analytics cluster.' },
  { type: 'algolia', name: 'Algolia', category: 'Search engines', aliases: 'search full-text instant facets', description: 'Algolia hosted search indices.' },
  { type: 'meilisearch', name: 'Meilisearch', category: 'Search engines', aliases: 'meili search full-text facets', description: 'Meilisearch fast full-text search engine.' },
  { type: 'typesense', name: 'Typesense', category: 'Search engines', aliases: 'search full-text typo facets', description: 'Typesense typo-tolerant search engine.' },
  { type: 'azure-ai-search', name: 'Azure AI Search', category: 'Search engines', aliases: 'azure microsoft cognitive search full-text vector rag', description: 'Azure AI Search hybrid and vector indices.' },

  // Metrics and time series (3)
  { type: 'prometheus', name: 'Prometheus', category: 'Metrics and time series', aliases: 'promql metrics monitoring', description: 'Prometheus HTTP query API and PromQL.' },
  { type: 'alertmanager', name: 'Alertmanager', category: 'Metrics and time series', aliases: 'prometheus alerts alerting silences on-call', description: 'Prometheus Alertmanager alerts and silences.' },
  { type: 'influxdb', name: 'InfluxDB', category: 'Metrics and time series', aliases: 'influx influxql flux time series metrics', description: 'InfluxDB time-series database.' },

  // Logs (5)
  { type: 'logs', name: 'Log files', category: 'Logs', aliases: 'local files tail grep', description: 'Local structured and plain-text log files.' },
  { type: 'gcp-logging', name: 'Google Cloud Logging', category: 'Logs', aliases: 'google cloud logging gke stackdriver', description: 'Google Cloud Logging queries.' },
  { type: 'loki', name: 'Grafana Loki', category: 'Logs', aliases: 'grafana logql logs', description: 'Grafana Loki log aggregation via LogQL.' },
  { type: 'cloudwatch', name: 'Amazon CloudWatch Logs', category: 'Logs', aliases: 'aws amazon logs insights', description: 'AWS CloudWatch Log Groups and Logs Insights.' },
  { type: 'azure-monitor', name: 'Azure Monitor Logs', category: 'Logs', aliases: 'microsoft log analytics kql', description: 'Azure Monitor Log Analytics via KQL.' },

  // Remote access (2)
  { type: 'ssh', name: 'SSH', category: 'Remote access', aliases: 'shell terminal server runbook', description: 'Remote host access over SSH with command classification and approvals.' },
  { type: 'ssh-logs', name: 'SSH Logs', category: 'Remote access', aliases: 'log files server ssh', description: 'Read-only remote log files over SSH.' },

  // Kubernetes (1)
  { type: 'kubernetes', name: 'Kubernetes', category: 'Kubernetes', aliases: 'k8s cluster pods kubectl', description: 'Kubernetes cluster inspection, logs, and approval-gated mutations.' },

  // Cloud (5)
  { type: 'aws', name: 'Amazon Web Services', category: 'Cloud', aliases: 'amazon web services cloud iam ec2', description: 'AWS API connector across services.' },
  { type: 'gcp', name: 'Google Cloud', category: 'Cloud', aliases: 'google cloud platform gcp', description: 'Google Cloud Platform API connector.' },
  { type: 'azure', name: 'Microsoft Azure', category: 'Cloud', aliases: 'microsoft arm cloud', description: 'Microsoft Azure Resource Manager connector.' },
  { type: 'cloudflare', name: 'Cloudflare', category: 'Cloud', aliases: 'workers dns zones cdn r2 d1 kv', description: 'Cloudflare Zones, DNS, Workers, R2, D1, and KV.' },
  { type: 's3', name: 'S3 Object Storage', category: 'Cloud', aliases: 'aws amazon bucket object storage files r2 minio spaces backblaze b2', description: 'Amazon S3 and S3-compatible object storage buckets.' },

  // HTTP and APIs (2)
  { type: 'http', name: 'HTTP / REST API', category: 'HTTP and APIs', aliases: 'rest api openapi webhook graphql', description: 'Generic HTTP/REST API with host allowlists and OpenAPI templates.' },
  { type: 'mcp-server', name: 'External MCP Server', category: 'HTTP and APIs', aliases: 'model context protocol stdio sse streamable http', description: 'Federated stdio or Streamable HTTP MCP server with pinned tool schemas.' },
]);

const verifyFull = port => ({ connection: { ...(port ? { port } : {}), sslMode: 'verify-full' } });
const tls = (extra = {}) => ({ connection: { tls: true, ...extra } });

export const COMPATIBLE_SERVICES = Object.freeze([
  // PostgreSQL-compatible (12)
  { id: 'supabase', type: 'postgres', group: PG, name: 'Supabase', mark: 'supabase.svg', preset: verifyFull(), description: 'Supabase Postgres. Use the direct connection or session pooler over verified TLS.' },
  { id: 'neon', type: 'postgres', group: PG, name: 'Neon', mark: 'neon.svg', preset: verifyFull(), description: 'Neon serverless Postgres over verified TLS. Use the direct host.' },
  { id: 'aws-rds', type: 'postgres', group: PG, name: 'Amazon Aurora and RDS for PostgreSQL', mark: 'aws-rds.svg', search: 'aws amazon aurora rds', description: 'With a database user and password. Paste the Amazon RDS CA bundle for full verification.' },
  { id: 'cloud-sql', type: 'postgres', group: PG, name: 'Cloud SQL for PostgreSQL', mark: 'gcp-cloud-sql.svg', search: 'google gcp', description: 'Instance IP with server CA certificate, or Cloud SQL Auth Proxy on this computer.' },
  { id: 'alloydb', type: 'postgres', group: PG, name: 'AlloyDB for PostgreSQL', mark: 'gcp-alloydb.svg', search: 'google gcp', description: 'Instance IP with cluster CA certificate, or AlloyDB Auth Proxy on this computer.' },
  { id: 'azure', type: 'postgres', group: PG, name: 'Azure Database for PostgreSQL', mark: 'azure-postgresql.svg', preset: verifyFull(), search: 'microsoft flexible server', description: 'Flexible server with a database user and password over verified TLS.' },
  { id: 'timescale', type: 'postgres', group: PG, name: 'TimescaleDB', mark: 'timescale.svg', search: 'tiger data cloud time series', description: 'TimescaleDB and Tiger Cloud: hypertables read as tables and continuous aggregates as views.' },
  { id: 'postgis', type: 'postgres', group: PG, name: 'PostGIS', mark: 'postgis.svg', search: 'spatial geometry geography gis', preset: { advanced: { allowedFunctions: ['st_asgeojson', 'st_astext', 'st_area', 'st_contains', 'st_distance', 'st_dwithin', 'st_intersects', 'st_length', 'st_srid', 'st_within', 'st_x', 'st_y'] } }, description: 'PostgreSQL with PostGIS spatial read-only functions pre-allowed under Advanced.' },
  { id: 'cockroachdb', type: 'postgres', group: PG, name: 'CockroachDB', mark: 'cockroachdb.svg', preset: verifyFull(26257), search: 'cockroach labs', description: 'Port 26257 with the cluster CA certificate.' },
  { id: 'yugabytedb', type: 'postgres', group: PG, name: 'YugabyteDB', mark: 'yugabytedb.svg', preset: { connection: { port: 5433 } }, search: 'ysql yugabyte aeon', description: 'YugabyteDB YSQL API, on port 5433 by default.' },
  { id: 'edb', type: 'postgres', group: PG, name: 'EDB Postgres', mark: 'edb.png', search: 'enterprisedb advanced server biganimal', description: 'EDB Postgres Advanced Server and EDB Postgres AI.' },
  { id: 'greenplum', type: 'postgres', group: PG, name: 'Greenplum', mark: 'greenplum.png', search: 'mpp warehouse', description: 'Greenplum PostgreSQL interface.' },

  // MySQL-compatible (13)
  { id: 'mariadb', type: 'mysql', group: MYSQL, name: 'MariaDB', mark: 'mariadb.svg', search: 'skysql', description: 'MariaDB Server and MariaDB Cloud through the MySQL connector.' },
  { id: 'aws-rds', type: 'mysql', group: MYSQL, name: 'Amazon Aurora and RDS for MySQL', mark: 'aws-rds.svg', search: 'aws amazon aurora rds', description: 'With a database user and password. Paste the Amazon RDS CA bundle for full verification.' },
  { id: 'cloud-sql', type: 'mysql', group: MYSQL, name: 'Cloud SQL for MySQL', mark: 'gcp-cloud-sql.svg', search: 'google gcp', description: 'Instance IP with server CA certificate, or Cloud SQL Auth Proxy on this computer.' },
  { id: 'azure', type: 'mysql', group: MYSQL, name: 'Azure Database for MySQL', mark: 'azure-mysql.svg', search: 'microsoft flexible server', preset: verifyFull(), description: 'Flexible server with a database user and password over verified TLS.' },
  { id: 'planetscale', type: 'mysql', group: MYSQL, name: 'PlanetScale', mark: 'planetscale.svg', preset: verifyFull(), search: 'vitess', description: 'PlanetScale MySQL endpoint over verified TLS with branch credentials.' },
  { id: 'vitess', type: 'mysql', group: MYSQL, name: 'Vitess', mark: 'vitess.svg', search: 'vtgate', description: 'Vitess through vtgate MySQL port.' },
  { id: 'tidb', type: 'mysql', group: MYSQL, name: 'TiDB', mark: 'tidb.svg', preset: { connection: { port: 4000 } }, search: 'pingcap tidb cloud', description: 'TiDB and TiDB Cloud, on port 4000 by default.' },
  { id: 'singlestore', type: 'mysql', group: MYSQL, name: 'SingleStore', mark: 'singlestore.png', search: 'memsql helios', description: 'SingleStore Helios and self-managed SingleStore through the MySQL protocol.' },
  { id: 'percona', type: 'mysql', group: MYSQL, name: 'Percona Server for MySQL', mark: 'percona.svg', description: 'Percona Server for MySQL and Percona XtraDB Cluster.' },
  { id: 'oceanbase', type: 'mysql', group: MYSQL, name: 'OceanBase', mark: 'oceanbase.svg', preset: { connection: { port: 2881 } }, description: 'OceanBase in MySQL mode, on port 2881 by default.' },
  { id: 'polardb', type: 'mysql', group: MYSQL, name: 'PolarDB for MySQL', mark: 'polardb.png', search: 'alibaba cloud', description: 'Alibaba Cloud PolarDB for MySQL.' },
  { id: 'starrocks', type: 'mysql', group: MYSQL, name: 'StarRocks', mark: 'starrocks.svg', preset: { connection: { port: 9030 } }, search: 'celerdata', description: 'StarRocks through the frontend MySQL port, 9030 by default.' },
  { id: 'doris', type: 'mysql', group: MYSQL, name: 'Apache Doris', mark: 'doris.svg', preset: { connection: { port: 9030 } }, search: 'velodb selectdb', description: 'Apache Doris through the frontend MySQL port, 9030 by default.' },

  // SQL Server & Oracle-compatible (3 + 2)
  { id: 'azure-sql', type: 'sqlserver', group: MSSQL, name: 'Azure SQL Database', mark: 'azure-sql.svg', search: 'microsoft mssql', description: 'With SQL authentication over verified TLS.' },
  { id: 'azure-sql-mi', type: 'sqlserver', group: MSSQL, name: 'Azure SQL Managed Instance', mark: 'azure-sql-mi.svg', search: 'microsoft mssql', description: 'With SQL authentication over verified TLS.' },
  { id: 'aws-rds', type: 'sqlserver', group: MSSQL, name: 'Amazon RDS for SQL Server', mark: 'aws-rds.svg', search: 'aws amazon mssql', description: 'With SQL authentication and optional RDS CA bundle.' },
  { id: 'aws-rds', type: 'oracle', group: ORACLE, name: 'Amazon RDS for Oracle', mark: 'aws-rds.svg', search: 'aws amazon', description: 'With database user and password and optional RDS CA bundle.' },
  { id: 'autonomous', type: 'oracle', group: ORACLE, name: 'Oracle Autonomous Database', mark: 'oracle.svg', search: 'adb atp adw oci', preset: { connection: { port: 1522, sslMode: 'verify-full' } }, description: 'Over TLS without a wallet on port 1522.' },

  // MongoDB-compatible (6)
  { id: 'atlas', type: 'mongodb', group: MONGO, name: 'MongoDB Atlas', mark: 'mongodb.svg', preset: tls({ mode: 'uri' }), description: 'With the cluster mongodb+srv:// connection string and database user.' },
  { id: 'documentdb', type: 'mongodb', group: MONGO, name: 'Amazon DocumentDB', mark: 'aws-documentdb.svg', preset: tls(), search: 'aws amazon', description: 'Over TLS with the Amazon RDS CA bundle.' },
  { id: 'cosmosdb', type: 'mongodb', group: MONGO, name: 'Azure Cosmos DB for MongoDB', mark: 'cosmosdb.svg', preset: tls(), search: 'microsoft ru vcore', description: 'RU and vCore accounts over TLS.' },
  { id: 'ferretdb', type: 'mongodb', group: MONGO, name: 'FerretDB', description: 'FerretDB MongoDB API on PostgreSQL.' },
  { id: 'percona', type: 'mongodb', group: MONGO, name: 'Percona Server for MongoDB', mark: 'percona.svg', description: 'Percona Server for MongoDB.' },
  { id: 'firestore', type: 'mongodb', group: MONGO, name: 'Firestore with MongoDB compatibility', mark: 'firestore.svg', preset: tls({ mode: 'uri' }), search: 'google gcp firebase', description: 'Firestore MongoDB-compatible endpoint and credentials.' },

  // Redis-compatible (8)
  { id: 'valkey', type: 'redis', group: REDIS, name: 'Valkey', mark: 'valkey.svg', description: 'Valkey through the Redis connector.' },
  { id: 'elasticache', type: 'redis', group: REDIS, name: 'Amazon ElastiCache and MemoryDB', mark: 'aws-elasticache.svg', preset: tls(), search: 'aws amazon memorydb', description: 'In-transit encryption with AUTH token or ACL user.' },
  { id: 'memorystore', type: 'redis', group: REDIS, name: 'Memorystore for Redis and Valkey', mark: 'gcp-memorystore.svg', preset: tls(), search: 'google gcp', description: 'In-transit encryption with instance CA certificate.' },
  { id: 'azure', type: 'redis', group: REDIS, name: 'Azure Cache for Redis', mark: 'azure-cache-redis.svg', preset: tls({ port: 6380 }), search: 'microsoft azure managed redis', description: 'Over TLS with access key on port 6380 (or 10000 for Azure Managed Redis).' },
  { id: 'upstash', type: 'redis', group: REDIS, name: 'Upstash', mark: 'upstash.svg', preset: { connection: { tls: true }, credentials: { user: 'default' } }, description: 'Over TLS with the default user and password.' },
  { id: 'dragonfly', type: 'redis', group: REDIS, name: 'Dragonfly', mark: 'dragonfly.svg', search: 'dragonflydb', description: 'Dragonfly Redis-compatible API.' },
  { id: 'keydb', type: 'redis', group: REDIS, name: 'KeyDB', description: 'KeyDB Redis-compatible API.' },
  { id: 'garnet', type: 'redis', group: REDIS, name: 'Garnet', mark: 'garnet.png', search: 'microsoft', description: 'Microsoft Garnet RESP API.' },

  // Cassandra-compatible (3)
  { id: 'scylladb', type: 'cassandra', group: CQL, name: 'ScyllaDB', mark: 'scylladb.svg', search: 'scylla cloud', description: 'ScyllaDB and ScyllaDB Cloud through CQL.' },
  { id: 'keyspaces', type: 'cassandra', group: CQL, name: 'Amazon Keyspaces', mark: 'aws-keyspaces.svg', preset: { tls: true }, search: 'aws amazon', description: 'Over TLS on port 9142 with service-specific credentials.' },
  { id: 'azure', type: 'cassandra', group: CQL, name: 'Azure Managed Instance for Apache Cassandra', mark: 'azure-cassandra.svg', preset: { tls: true }, search: 'microsoft', description: 'Over TLS with database user and password.' },

  // Prometheus-compatible (5)
  { id: 'thanos', type: 'prometheus', group: PROM, name: 'Thanos', mark: 'thanos.svg', description: 'Thanos Query Prometheus API.' },
  { id: 'mimir', type: 'prometheus', group: PROM, name: 'Grafana Mimir', mark: 'mimir.svg', description: 'Grafana Mimir Prometheus API (set tenant when multi-tenant).' },
  { id: 'cortex', type: 'prometheus', group: PROM, name: 'Cortex', mark: 'cortex.svg', description: 'Cortex Prometheus API (set tenant when multi-tenant).' },
  { id: 'victoriametrics', type: 'prometheus', group: PROM, name: 'VictoriaMetrics', mark: 'victoriametrics.png', search: 'vmselect', description: 'VictoriaMetrics Prometheus API.' },
  { id: 'grafana-cloud', type: 'prometheus', group: PROM, name: 'Grafana Cloud Metrics', mark: 'grafana.svg', preset: { auth: { mode: 'basic' } }, description: 'With stack instance ID and access policy token.' },

  // Next to base type (19)
  { id: 'pocketbase', type: 'sqlite', name: 'PocketBase', search: 'pb_data backend', description: 'Choose pb_data/data.db in the PocketBase folder.' },
  { id: 'starburst', type: 'trino', name: 'Starburst', mark: 'starburst.svg', search: 'galaxy enterprise', description: 'Starburst Galaxy and Starburst Enterprise through Trino.' },
  { id: 'azure', type: 'databricks', name: 'Azure Databricks', mark: 'azure-databricks.svg', search: 'microsoft', description: 'Azure Databricks workspaces and SQL warehouses.' },
  { id: 'aws', type: 'opensearch', name: 'Amazon OpenSearch Service', mark: 'aws-opensearch.svg', search: 'aws amazon', description: 'With fine-grained access control and internal user/password.' },
  { id: 'cloud', type: 'elasticsearch', name: 'Elastic Cloud', mark: 'elasticsearch.svg', search: 'elastic', description: 'Elastic Cloud deployments and serverless projects with API key.' },
  { id: 'aura', type: 'neo4j', name: 'Neo4j AuraDB', mark: 'neo4j.svg', description: 'With neo4j+s:// URI and instance credentials.' },
  { id: 'cloud', type: 'influxdb', name: 'InfluxDB Cloud', mark: 'influxdb.svg', description: 'InfluxDB Cloud with an API token.' },
  { id: 'zilliz', type: 'milvus', name: 'Zilliz Cloud', mark: 'zilliz.png', search: 'managed serverless dedicated', preset: { auth: { method: 'token' } }, description: 'Zilliz Cloud managed Milvus endpoint and API key.' },
  { id: 'cloud', type: 'qdrant', name: 'Qdrant Cloud', mark: 'qdrant.svg', search: 'managed', preset: { auth: { method: 'apiKey' } }, description: 'Cluster URL on port 6333 with API key.' },
  { id: 'cloud', type: 'weaviate', name: 'Weaviate Cloud', mark: 'weaviate.svg', search: 'managed serverless wcd', preset: { auth: { method: 'apiKey' } }, description: 'Cluster REST endpoint and API key.' },
  { id: 'cloud', type: 'chroma', name: 'Chroma Cloud', mark: 'chroma.svg', search: 'managed trychroma', preset: { url: 'https://api.trychroma.com', auth: { method: 'token' } }, description: 'API key, tenant ID, and database name.' },
  { id: 'cloud', type: 'meilisearch', name: 'Meilisearch Cloud', mark: 'meilisearch.svg', search: 'managed', preset: { auth: { method: 'apiKey' } }, description: 'Project URL and search/admin key.' },
  { id: 'cloud', type: 'typesense', name: 'Typesense Cloud', mark: 'typesense.png', search: 'managed', description: 'Load-balanced cluster endpoint and API key.' },
  { id: 'grafana-cloud', type: 'loki', name: 'Grafana Cloud Logs', mark: 'grafana.svg', description: 'Stack user ID and access policy token.' },
  { id: 'eks', type: 'kubernetes', name: 'Amazon EKS', mark: 'aws-eks.svg', search: 'aws amazon', description: 'Cluster from kubeconfig with AWS CLI authentication.' },
  { id: 'gke', type: 'kubernetes', name: 'Google Kubernetes Engine', mark: 'gcp-gke.svg', search: 'google gcp gke', description: 'Cluster from kubeconfig with gke-gcloud-auth-plugin.' },
  { id: 'aks', type: 'kubernetes', name: 'Azure Kubernetes Service', mark: 'azure-aks.svg', search: 'microsoft aks', description: 'Cluster from kubeconfig with kubelogin.' },
  { id: 'openshift', type: 'kubernetes', name: 'Red Hat OpenShift', search: 'okd', description: 'OpenShift cluster from kubeconfig or service account token.' },
  { id: 'k3s', type: 'kubernetes', name: 'k3s', mark: 'k3s.svg', search: 'rancher k3d', description: 'k3s cluster from kubeconfig.' },
]);

const BASE_BY_TYPE = new Map(BUILTIN_CONNECTOR_TYPES.map(c => [c.type, c]));

/**
 * Build the full 124-card grouped catalog (53 base types + 71 compatible service cards),
 * optionally merging live base connector metadata from the GRAI daemon.
 */
export function buildConnectorCatalog(daemonBaseCards = null, daemonCards = null) {
  const baseList = Array.isArray(daemonBaseCards) && daemonBaseCards.length > 0
    ? daemonBaseCards
    : BUILTIN_CONNECTOR_TYPES;
  const serverCardByKey = new Map();
  if (Array.isArray(daemonCards)) {
    for (const c of daemonCards) {
      if (isRecord(c) && typeof c.key === 'string') serverCardByKey.set(c.key, c);
    }
  }

  const byCategory = new Map(CONNECTOR_CATEGORIES.map(name => [name, []]));
  const addCard = (category, card) => {
    const list = byCategory.get(category) ?? [];
    if (!byCategory.has(category)) byCategory.set(category, list);
    list.push(card);
  };

  for (const raw of baseList) {
    const fallback = BASE_BY_TYPE.get(raw.type);
    const serverBase = serverCardByKey.get(raw.type);
    const category = raw.category || fallback?.category || 'Other';
    const baseMark = raw.mark || serverBase?.mark || '';
    const baseIconUrl = raw.iconUrl || serverBase?.iconUrl || fallbackIconUrlForType(raw.type, baseMark);
    const baseCard = {
      type: raw.type,
      variant: null,
      name: raw.name || fallback?.name || raw.type,
      category,
      description: raw.description || fallback?.description || '',
      aliases: raw.aliases || fallback?.aliases || '',
      compatibleWith: null,
      mark: baseMark || (baseIconUrl ? baseIconUrl.split('/').pop() : ''),
      iconUrl: baseIconUrl,
      presetConfig: raw.presetConfig ?? null,
      tools: raw.tools ?? null,
      available: raw.available !== false,
    };
    addCard(category, baseCard);

    for (const svc of COMPATIBLE_SERVICES) {
      if (svc.type !== baseCard.type) continue;
      const targetCategory = svc.group || category;
      const serverSvc = serverCardByKey.get(`${baseCard.type}:${svc.id}`);
      const svcMark = serverSvc?.mark || svc.mark || baseCard.mark;
      const svcIconUrl = serverSvc?.iconUrl || fallbackIconUrlForType(baseCard.type, svcMark);
      addCard(targetCategory, {
        type: baseCard.type,
        variant: svc.id,
        name: svc.name,
        category: targetCategory,
        description: svc.description,
        aliases: [svc.search || '', baseCard.aliases, baseCard.name, baseCard.category].filter(Boolean).join(' '),
        compatibleWith: baseCard.name,
        mark: svcMark || (svcIconUrl ? svcIconUrl.split('/').pop() : ''),
        iconUrl: svcIconUrl,
        presetConfig: svc.preset ?? null,
        tools: baseCard.tools,
        available: baseCard.available,
      });
    }
  }

  return [...byCategory.entries()]
    .filter(([, cards]) => cards.length > 0)
    .map(([name, cards]) => ({ name, cards }));
}

function tokenize(text) {
  return String(text || '').toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
}

export function filterCatalog(groups, query, category = 'ALL') {
  const wanted = tokenize(query);
  const out = [];
  for (const g of groups) {
    if (category && category !== 'ALL' && g.name !== category) continue;
    const cards = !wanted.length
      ? g.cards
      : g.cards.filter(card => {
        const words = tokenize([card.name, card.type, card.variant, card.compatibleWith, card.aliases, g.name].join(' '));
        return wanted.every(w => words.some(word => word.startsWith(w)));
      });
    if (cards.length) out.push({ name: g.name, cards });
  }
  return out;
}

// ── Built-in Fallback JSON Schemas (used before/without daemon schema fetch) ──

function sqlSchema(defaultPort, defaultUser) {
  return {
    type: 'object',
    properties: {
      connection: {
        type: 'object',
        title: 'Connection',
        required: ['host', 'port', 'database'],
        properties: {
          host: { type: 'string', title: 'Host', default: '127.0.0.1' },
          port: { type: 'integer', title: 'Port', default: defaultPort },
          database: { type: 'string', title: 'Database' },
          sslMode: {
            type: 'string',
            title: 'TLS mode',
            enum: ['disable', 'require', 'verify-ca', 'verify-full'],
            default: 'require',
            'x-env-default': { prod: 'verify-full' },
          },
          caCert: { type: 'string', title: 'CA Certificate (PEM)', 'x-widget': 'textarea', 'x-advanced': true },
        },
      },
      credentials: {
        type: 'object',
        title: 'Credentials',
        properties: {
          user: { type: 'string', title: 'Username', default: defaultUser },
          password: { type: 'string', title: 'Password', format: 'password', 'x-secret': true },
        },
      },
      advanced: {
        type: 'object',
        title: 'Advanced',
        'x-advanced': true,
        properties: {
          readOnly: { type: 'boolean', title: 'Enforce read-only session', default: false },
          allowedFunctions: { type: 'array', title: 'Allowed read-only SQL functions', items: { type: 'string' } },
        },
      },
    },
  };
}

export function fallbackSchemaForType(type) {
  if (type === 'postgres') return sqlSchema(5432, 'postgres');
  if (type === 'mysql') return sqlSchema(3306, 'root');
  if (type === 'sqlserver') return sqlSchema(1433, 'sa');
  if (type === 'oracle') return sqlSchema(1521, 'system');
  if (type === 'sqlite' || type === 'duckdb' || type === 'h2' || type === 'msaccess') {
    return {
      type: 'object',
      properties: {
        connection: {
          type: 'object',
          title: 'Database file',
          required: ['path'],
          properties: {
            path: { type: 'string', title: 'Absolute file path' },
            readOnly: { type: 'boolean', title: 'Open read-only', default: false },
          },
        },
      },
    };
  }
  if (type === 'mongodb') {
    return {
      type: 'object',
      properties: {
        connection: {
          type: 'object',
          title: 'Connection',
          properties: {
            mode: { type: 'string', title: 'Mode', enum: ['host', 'uri'], default: 'host' },
            host: { type: 'string', title: 'Host', default: '127.0.0.1' },
            port: { type: 'integer', title: 'Port', default: 27017 },
            uri: { type: 'string', title: 'Connection URI', format: 'password', 'x-secret': true },
            database: { type: 'string', title: 'Database' },
            tls: { type: 'boolean', title: 'Use TLS', default: false, 'x-env-default': { prod: true } },
          },
        },
        credentials: {
          type: 'object',
          title: 'Credentials',
          properties: {
            user: { type: 'string', title: 'Username' },
            password: { type: 'string', title: 'Password', format: 'password', 'x-secret': true },
          },
        },
      },
    };
  }
  if (type === 'redis') {
    return {
      type: 'object',
      properties: {
        connection: {
          type: 'object',
          title: 'Connection',
          required: ['host', 'port'],
          properties: {
            host: { type: 'string', title: 'Host', default: '127.0.0.1' },
            port: { type: 'integer', title: 'Port', default: 6379 },
            db: { type: 'integer', title: 'Database index', default: 0 },
            tls: { type: 'boolean', title: 'Use TLS', default: false, 'x-env-default': { prod: true } },
          },
        },
        credentials: {
          type: 'object',
          title: 'Credentials',
          properties: {
            user: { type: 'string', title: 'ACL Username' },
            password: { type: 'string', title: 'Password / AUTH token', format: 'password', 'x-secret': true },
          },
        },
      },
    };
  }
  if (type === 'http') {
    return {
      type: 'object',
      properties: {
        connection: {
          type: 'object',
          title: 'API endpoint',
          required: ['baseUrl'],
          properties: {
            baseUrl: { type: 'string', title: 'Base URL', placeholder: 'https://api.example.com' },
            allowedHosts: { type: 'array', title: 'Allowed hosts', items: { type: 'string' }, 'x-advanced': true },
          },
        },
        auth: {
          type: 'object',
          title: 'Authentication',
          properties: {
            mode: { type: 'string', title: 'Auth mode', enum: ['none', 'bearer', 'apiKey', 'basic'], default: 'bearer' },
            token: { type: 'string', title: 'API key / Bearer token', format: 'password', 'x-secret': true },
          },
        },
      },
    };
  }
  if (type === 'mcp-server') {
    return {
      type: 'object',
      properties: {
        connection: {
          type: 'object',
          title: 'MCP Server',
          required: ['transport'],
          properties: {
            transport: { type: 'string', title: 'Transport', enum: ['stdio', 'streamable-http'], default: 'streamable-http' },
            url: { type: 'string', title: 'Server URL' },
            command: { type: 'string', title: 'Command (for stdio)' },
            args: { type: 'array', title: 'Arguments', items: { type: 'string' } },
          },
        },
        auth: {
          type: 'object',
          title: 'Authentication',
          properties: {
            token: { type: 'string', title: 'Bearer token / API key', format: 'password', 'x-secret': true },
          },
        },
      },
    };
  }
  return {
    type: 'object',
    properties: {
      connection: {
        type: 'object',
        title: 'Connection',
        required: ['endpoint'],
        properties: {
          endpoint: { type: 'string', title: 'Endpoint / Host / URL' },
          tls: { type: 'boolean', title: 'Use TLS', default: true },
        },
      },
      credentials: {
        type: 'object',
        title: 'Credentials',
        properties: {
          user: { type: 'string', title: 'Username / Account ID' },
          secret: { type: 'string', title: 'API Key / Password / Token', format: 'password', 'x-secret': true },
        },
      },
    },
  };
}

// ── Schema Compilation & Helpers ──

const pointerOf = pointerOfPath;
const OPTIONAL_HOST_SECTIONS = new Set(['sshTunnel', 'jump']);

export function isSecretSchema(prop, pointer, declaredSecretPointers) {
  return isSchemaSecretField(prop, pointer, declaredSecretPointers);
}

export function compileSchemaFields(schema, env = 'dev', secretFields = [], currentValues = null) {
  return compileFormSchemaFields(schema, env, secretFields, currentValues);
}

function getByPath(obj, path) {
  let cur = obj;
  for (const key of path) {
    if (!isRecord(cur) || !Object.hasOwn(cur, key)) return undefined;
    cur = cur[key];
  }
  return cur;
}

function setByPath(obj, path, value) {
  let cur = obj;
  for (let i = 0; i < path.length - 1; i++) {
    const k = path[i];
    if (!isRecord(cur[k])) cur[k] = {};
    cur = cur[k];
  }
  cur[path[path.length - 1]] = value;
}

function deepMergeConfig(target, patch) {
  const out = isRecord(target) ? { ...target } : {};
  if (!isRecord(patch)) return out;
  for (const [k, v] of Object.entries(patch)) {
    if (v === null) {
      delete out[k];
    } else if (isRecord(v)) {
      out[k] = deepMergeConfig(isRecord(out[k]) ? out[k] : {}, v);
    } else if (Array.isArray(v)) {
      out[k] = [...v];
    } else {
      out[k] = v;
    }
  }
  return out;
}

function applyConfigPatchToValuesMap(valuesMap, patch, prefix = []) {
  if (!isRecord(patch)) return;
  for (const [k, v] of Object.entries(patch)) {
    const nextPath = [...prefix, k];
    if (isRecord(v)) {
      applyConfigPatchToValuesMap(valuesMap, v, nextPath);
    } else {
      valuesMap.set(pointerOf(nextPath), Array.isArray(v) ? [...v] : v);
    }
  }
}

/**
 * Collect non-secret config + encrypted/referenced secret payloads.
 * In MCP Apps widget mode, direct secret values are ALWAYS encrypted via
 * `encryptSecretEnvelope` and NEVER emitted in plaintext.
 */
export async function buildSubmissionPayload({
  fields,
  values,
  secretState,
  mode,
  daemonPublicKeyJwk,
  ticketId,
  configPatchOverlay = null,
  cryptoImpl = globalThis.crypto,
}) {
  let config = {};
  const secrets = {};
  const missingRequired = [];

  // Determine which optional host sections (sshTunnel / jump) are inactive (empty host).
  const inactiveOptionalRoots = new Set();
  for (const rootKey of OPTIONAL_HOST_SECTIONS) {
    const hostVal = values.get(`/${rootKey}/host`);
    if (typeof hostVal !== 'string' || hostVal.trim() === '') {
      inactiveOptionalRoots.add(rootKey);
    }
  }

  for (const field of fields) {
    if (field.optionalSectionRoot && inactiveOptionalRoots.has(field.optionalSectionRoot)) {
      continue;
    }
    if (field.secret) {
      const entry = secretState.get(field.pointer) || { source: 'direct', value: '', path: '', selector: 'raw', key: '', ref: '' };
      if (entry.source === 'direct') {
        const raw = typeof entry.value === 'string' ? entry.value : '';
        if (!raw) {
          if (field.required) missingRequired.push(field.title);
          continue;
        }
        if (daemonPublicKeyJwk && ticketId) {
          const envelope = await encryptSecretEnvelope({
            plaintext: raw,
            daemonPublicKeyJwk,
            ticketId,
            fieldName: field.pointer,
            cryptoImpl,
          });
          secrets[field.pointer] = { source: 'encrypted_envelope', envelope };
        } else if (mode === 'loopback') {
          secrets[field.pointer] = { source: 'loopback_value', value: raw };
        } else {
          throw new Error(`Refusing to submit "${field.title}" without a daemon ephemeral public key and one-time ticket.`);
        }
      } else if (mode !== 'loopback') {
        // GRAI reads local files, environment variables and secret stores only for its own page.
        throw new Error(`Choose the local source of "${field.title}" in GRAI: press Open in GRAI.`);
      } else if (entry.source === 'file') {
        const filePath = (entry.path || '').trim();
        if (!filePath) {
          if (field.required) missingRequired.push(field.title);
          continue;
        }
        secrets[field.pointer] = {
          source: 'file',
          path: filePath,
          selector: entry.selector || 'raw',
          ...(entry.key ? { key: entry.key.trim() } : {}),
        };
      } else if (entry.source === 'env' || entry.source === 'store') {
        const ref = (entry.ref || '').trim();
        if (!ref) {
          if (field.required) missingRequired.push(field.title);
          continue;
        }
        secrets[field.pointer] = { source: entry.source, ref };
      }
      continue;
    }

    const val = values.get(field.pointer);
    const isEmpty = val === undefined || val === null || val === '' || (Array.isArray(val) && val.length === 0);
    if (isEmpty) {
      if (field.required) missingRequired.push(field.title);
      continue;
    }
    setByPath(config, field.path, val);
  }

  if (isRecord(configPatchOverlay) && Object.keys(configPatchOverlay).length > 0) {
    config = deepMergeConfig(config, configPatchOverlay);
  }

  // Final guard: omit inactive empty optional sshTunnel / jump blocks completely for direct connections!
  for (const rootKey of inactiveOptionalRoots) {
    delete config[rootKey];
  }

  return { config, secrets, missingRequired };
}

export function mountConnectionForm(win, options = {}) {
  const doc = win.document;
  const byId = id => doc.getElementById(id);

  let catalog = buildConnectorCatalog();
  let iconDataUris = {};
  let selectedCategory = 'ALL';
  let searchQuery = '';
  let selectedCard = null;
  let currentSpec = null;
  let compiledFields = [];
  let ownedDiscoveryPointers = new Set();
  const fieldValues = new Map();
  const dirtyFields = new Set();
  const secretState = new Map();
  const secretInputs = new Map();
  const sectionOpenState = new Map();
  const takenNames = new Set();
  let nameTouched = false;
  let nameTimer = null;
  let validationErrors = {};
  let detectedPaste = null;
  let suggestionCtrl = null;
  let activePickers = [];
  let configPatchOverlay = {};
  let pendingConfirmation = null;
  let pendingTrustRetry = null;
  let busy = false;
  let destroyed = false;

  const clearNode = node => {
    if (!node) return;
    if (typeof node.replaceChildren === 'function') node.replaceChildren();
    else node.textContent = '';
  };

  const syncQuickPastePlaceholder = () => {
    const qpBar = byId('quick-paste-bar');
    const qpIn = byId('quick-paste-input');
    const type = selectedCard?.type || '';
    const schema = currentSpec?.schema || null;
    const variant = selectedCard?.variant || null;
    const canPaste = supportsConnectionUrlPaste(type, schema, variant);
    if (qpBar) qpBar.hidden = !canPaste;
    if (qpIn) qpIn.placeholder = connectionUrlPlaceholder(type, schema, variant);
  };

  const showError = (msg, title = '') => {
    const titleEl = byId('form-error-title');
    if (titleEl) {
      titleEl.textContent = title;
      titleEl.hidden = !title;
    }
    byId('form-error-message').textContent = msg;
    byId('form-error').hidden = !msg;
  };
  const showSuccess = msg => {
    byId('form-success-message').textContent = msg;
    byId('form-success').hidden = !msg;
  };

  const updateSecurityBadge = () => {
    const badge = byId('security-badge');
    if (transport.getEphemeralPublicKey() && transport.getTicket()) {
      badge.textContent = 'WebCrypto E2E encrypted';
      badge.className = 'gw-badge gw-badge--success';
    } else if (transport.mode === 'loopback') {
      badge.textContent = 'Authenticated loopback';
      badge.className = 'gw-badge gw-badge--brand';
    } else {
      badge.textContent = 'Awaiting form ticket';
      badge.className = 'gw-badge gw-badge--neutral';
    }
  };

  const buildLiveHelperConfig = () => {
    let config = {};
    const inactiveOptionalRoots = new Set();
    for (const rootKey of OPTIONAL_HOST_SECTIONS) {
      const hv = fieldValues.get(`/${rootKey}/host`);
      if (typeof hv !== 'string' || hv.trim() === '') inactiveOptionalRoots.add(rootKey);
    }
    for (const field of compiledFields) {
      if (field.secret) continue;
      if (field.optionalSectionRoot && inactiveOptionalRoots.has(field.optionalSectionRoot)) continue;
      const val = fieldValues.get(field.pointer);
      if (val === undefined || val === null || val === '' || (Array.isArray(val) && val.length === 0)) continue;
      setByPath(config, field.path, Array.isArray(val) ? [...val] : val);
    }
    if (isRecord(configPatchOverlay) && Object.keys(configPatchOverlay).length > 0) {
      config = deepMergeConfig(config, configPatchOverlay);
    }
    for (const rootKey of inactiveOptionalRoots) delete config[rootKey];
    return config;
  };

  const buildLiveHelperSecrets = () => {
    const out = {};
    for (const [ptr, entry] of secretState.entries()) {
      if (!entry) continue;
      if (entry.source === 'direct') {
        if (typeof entry.value === 'string' && entry.value.length > 0) out[ptr] = entry.value;
      } else if (entry.source === 'file') {
        if (typeof entry.path === 'string' && entry.path.trim()) {
          out[ptr] = {
            source: 'file',
            path: entry.path.trim(),
            selector: entry.selector || 'raw',
            ...(entry.key ? { key: entry.key.trim() } : {}),
          };
        }
      } else if (entry.source === 'env' || entry.source === 'store') {
        if (typeof entry.ref === 'string' && entry.ref.trim()) {
          out[ptr] = { source: entry.source, ref: entry.ref.trim() };
        }
      }
    }
    return out;
  };

  const getSelectedDatabases = () => {
    const dbSel = currentSpec?.schema?.['x-database-selection'];
    if (isRecord(dbSel) && typeof dbSel.path === 'string') {
      const v = fieldValues.get(dbSel.path);
      if (Array.isArray(v)) return v;
    }
    const v = fieldValues.get('/connection/databases') || fieldValues.get('/databases');
    return Array.isArray(v) ? v : [];
  };

  const setNameError = errMsg => {
    const nameEl = byId('conn-name');
    const errEl = byId('conn-name-error');
    if (errEl) {
      errEl.textContent = errMsg || '';
      errEl.hidden = !errMsg;
    }
    if (nameEl) {
      if (errMsg) nameEl.setAttribute('aria-invalid', 'true');
      else nameEl.removeAttribute('aria-invalid');
    }
  };

  const runProposeName = () => {
    if (destroyed || nameTouched || !selectedCard || !currentSpec) return;
    const detail = proposeConnectionNameDetail({
      type: selectedCard.type,
      config: buildLiveHelperConfig(),
      schema: currentSpec.schema,
      selectedDatabases: getSelectedDatabases(),
      takenNames,
    });
    if (detail.name) {
      const nameIn = byId('conn-name');
      if (nameIn) nameIn.value = detail.name;
      const hintEl = byId('conn-name-hint');
      if (hintEl) {
        hintEl.textContent = `Filled in from ${detail.source}.`;
        hintEl.className = 'gw-field__hint grai-autofill-hint';
      }
      setNameError(null);
    }
  };

  const scheduleProposeName = (immediate = false) => {
    if (nameTouched || destroyed) return;
    if (nameTimer !== null) {
      win.clearTimeout(nameTimer);
      nameTimer = null;
    }
    if (immediate) {
      runProposeName();
      return;
    }
    nameTimer = win.setTimeout(() => {
      nameTimer = null;
      runProposeName();
    }, 200);
  };

  const clearFieldError = pointer => {
    if (!Object.hasOwn(validationErrors, pointer)) return;
    delete validationErrors[pointer];
    const errEl = doc.querySelector(`[data-field-error-for="${pointer}"]`);
    if (errEl) {
      errEl.textContent = '';
      errEl.hidden = true;
    }
    const ctrlEl = doc.querySelector(`[data-field-pointer="${pointer}"]`);
    ctrlEl?.removeAttribute?.('aria-invalid');
    for (const p of activePickers) {
      if (p.kind === 'database' && p.picker.path === pointer) p.picker.setError('');
      else if (p.kind === 'project' && p.picker.path === pointer) p.picker.setError('');
      else if (p.kind === 'file' && (p.picker.rootPath === pointer || p.picker.path === pointer)) p.picker.setError(pointer, '');
    }
  };

  const syncInlineErrorsDom = () => {
    const scope = byId('config-step') || doc;
    const allErrEls = scope.querySelectorAll('[data-field-error-for]');
    for (const el of allErrEls) {
      const ptr = el.getAttribute('data-field-error-for');
      const msg = ptr && Object.hasOwn(validationErrors, ptr) ? validationErrors[ptr] : '';
      el.textContent = msg;
      el.hidden = !msg;
    }
    const allCtrls = scope.querySelectorAll('[data-field-pointer]');
    for (const el of allCtrls) {
      const ptr = el.getAttribute('data-field-pointer');
      if (ptr && Object.hasOwn(validationErrors, ptr)) el.setAttribute('aria-invalid', 'true');
      else el.removeAttribute('aria-invalid');
    }
    for (const p of activePickers) {
      if (p.kind === 'database') p.picker.setError(validationErrors[p.picker.path] || '');
      else if (p.kind === 'project') p.picker.setError(validationErrors[p.picker.path] || '');
      else if (p.kind === 'file') {
        p.picker.setError(p.picker.rootPath, validationErrors[p.picker.rootPath] || '');
        p.picker.setError(p.picker.path, validationErrors[p.picker.path] || '');
      }
    }
  };

  const applyValidationFeedback = (valRes, nameErr) => {
    validationErrors = { ...(valRes?.errorsByPointer || {}) };
    setNameError(nameErr || null);

    // Auto-expand any collapsed sections containing validation errors!
    const toExpand = Array.isArray(valRes?.collapsedSectionsToExpand) ? valRes.collapsedSectionsToExpand : [];
    for (const secKey of toExpand) {
      if (secKey === 'advanced') {
        const adv = byId('advanced-section');
        if (adv) {
          adv.open = true;
          adv.setAttribute('open', '');
        }
      } else {
        sectionOpenState.set(secKey, true);
        const det = doc.querySelector(`details[data-section-key="${secKey}"]`);
        if (det) {
          det.open = true;
          det.setAttribute('open', '');
        }
      }
    }

    syncInlineErrorsDom();

    const firstMsg = nameErr || valRes?.firstError || 'Fix the highlighted fields before continuing.';
    const extraCount = Object.keys(validationErrors).length + (nameErr ? 1 : 0) - 1;
    const summaryText = extraCount > 0 ? `${firstMsg} (+${extraCount} more)` : firstMsg;
    showError(summaryText, 'Check the connection settings');

    // Focus the first invalid control!
    if (nameErr) {
      byId('conn-name')?.focus?.();
    } else if (valRes?.firstInvalidPointer) {
      const target = (byId('config-step') || doc).querySelector(`[data-field-pointer="${valRes.firstInvalidPointer}"]`);
      target?.focus?.();
    }
    transport.reportSize?.(byId('connection-form'));
  };

  const notifyFieldMutated = (pointer, isSecret = false) => {
    dirtyFields.add(pointer);
    suggestionCtrl?.clearAutoFilled(pointer);
    clearFieldError(pointer);
    if (!isSecret) scheduleProposeName(false);
    suggestionCtrl?.schedule('both');
    for (const p of activePickers) {
      if (p.kind === 'database') p.picker.scheduleAutoLoad();
    }
  };

  const updateSuggestionsInPlace = snapshot => {
    if (destroyed || !suggestionCtrl) return;
    const scope = byId('config-step') || doc;

    const notesSlot = byId('helper-notes-slot');
    if (notesSlot) {
      const alertEl = suggestionCtrl.renderHelperNotes(snapshot.notes, snapshot.loadingService);
      clearNode(notesSlot);
      notesSlot.appendChild(alertEl);
    }

    if (Array.isArray(snapshot.newlyFilled) && snapshot.newlyFilled.length > 0) {
      for (const ptr of snapshot.newlyFilled) {
        const val = fieldValues.get(ptr);
        const ctrl = scope.querySelector(`[data-field-pointer="${ptr}"]`);
        if (ctrl && typeof ctrl.value !== 'undefined') {
          if (ctrl.type === 'checkbox') ctrl.checked = Boolean(val);
          else ctrl.value = Array.isArray(val) ? val.join(', ') : (val !== undefined && val !== null ? String(val) : '');
        }
      }
      syncReactiveFields();
      scheduleProposeName(false);
    }

    const slots = scope.querySelectorAll('[data-suggestion-slot]');
    for (const slot of slots) {
      const ptr = slot.getAttribute('data-suggestion-slot');
      if (!ptr) continue;
      const field = compiledFields.find(f => f.pointer === ptr);
      if (!field || field.secret) continue;
      const isTags = field.type === 'array';
      const curVal = fieldValues.get(ptr);
      clearNode(slot);
      const suggEl = suggestionCtrl.renderFieldSuggestions(ptr, curVal, isTags, pickedVal => {
        if (isTags) {
          const prev = Array.isArray(fieldValues.get(ptr)) ? fieldValues.get(ptr) : [];
          const next = [...new Set([...prev, pickedVal])];
          fieldValues.set(ptr, next);
          const ctrl = scope.querySelector(`[data-field-pointer="${ptr}"]`);
          if (ctrl) ctrl.value = next.join(', ');
        } else {
          const nextVal = (field.type === 'integer' || field.type === 'number') ? Number(pickedVal) : pickedVal;
          fieldValues.set(ptr, nextVal);
          const ctrl = scope.querySelector(`[data-field-pointer="${ptr}"]`);
          if (ctrl) ctrl.value = String(nextVal);
        }
        notifyFieldMutated(ptr, false);
        syncReactiveFields(ptr);
        updateSuggestionsInPlace(suggestionCtrl.getState());
      });
      const ctrl = scope.querySelector(`[data-field-pointer="${ptr}"]`);
      if (suggEl) {
        slot.appendChild(suggEl);
        if (ctrl && suggEl.datalistId && ctrl.tagName === 'INPUT') {
          ctrl.setAttribute('list', suggEl.datalistId);
        }
      } else if (ctrl && ctrl.tagName === 'INPUT') {
        ctrl.removeAttribute('list');
      }
    }

    const hints = scope.querySelectorAll('[data-autofill-hint]');
    for (const hEl of hints) {
      const ptr = hEl.getAttribute('data-autofill-hint');
      const meta = ptr ? snapshot.autoFilledMeta?.[ptr] : null;
      if (meta?.source) {
        hEl.textContent = `Filled in from ${meta.source}.`;
        hEl.hidden = false;
      } else {
        hEl.textContent = '';
        hEl.hidden = true;
      }
    }
    transport.reportSize?.(byId('connection-form'));
  };

  const destroyPickers = () => {
    for (const p of activePickers) p.picker.destroy?.();
    activePickers = [];
    const slot = byId('discovery-fields');
    if (slot) {
      clearNode(slot);
      slot.hidden = true;
    }
  };

  // The confirmation box either trusts what a test found (GRAI's page) or, inside an AI
  // app, sends the person to GRAI's page: only the person confirms trust or allows a
  // connection to use this computer.
  const setConfirmationBoxMode = finishInGrai => {
    const title = byId('host-key-confirm-title');
    const badge = byId('host-key-confirm-badge');
    const button = byId('trust-host-key-button');
    if (title) title.textContent = finishInGrai ? 'Finish in GRAI' : 'SSH host key verification required';
    if (badge) badge.textContent = finishInGrai ? 'In GRAI' : 'Host key';
    if (button) button.textContent = finishInGrai ? 'Open in GRAI' : 'Trust host key & re-test';
  };

  const showHostKeyConfirmationBox = (conf, onRetry) => {
    setConfirmationBoxMode(false);
    const box = byId('test-result-box');
    const alert = byId('test-result-alert');
    const summary = byId('test-result-summary');
    const confirmBox = byId('host-key-confirm-box');
    const confirmText = byId('host-key-confirm-text');
    const confirmKv = byId('host-key-confirm-kv');
    pendingConfirmation = conf;
    pendingTrustRetry = onRetry || null;
    if (box) box.hidden = false;
    if (alert) alert.className = 'gw-alert gw-alert--warning';
    if (summary) summary.textContent = conf.text || 'SSH host key verification required before connecting.';
    if (confirmBox) confirmBox.hidden = false;
    if (confirmText) confirmText.textContent = conf.text || 'Compare this host key fingerprint with your SSH server, then click Trust host key & re-test.';
    const data = isRecord(conf.data) ? conf.data : {};
    const hkRows = [];
    if (data.host) hkRows.push(['Host', data.port ? `${data.host}:${data.port}` : String(data.host)]);
    if (data.keyType) hkRows.push(['Key type', String(data.keyType)]);
    if (data.fingerprint) hkRows.push(['SHA-256 fingerprint', String(data.fingerprint)]);
    const hkNodes = hkRows.map(([k, v]) => {
      const row = doc.createElement('div');
      row.className = 'gw-kv__row';
      const dt = doc.createElement('dt');
      dt.className = 'gw-kv__key';
      dt.textContent = k;
      const dd = doc.createElement('dd');
      dd.className = 'gw-kv__value gw-mono';
      dd.textContent = v;
      row.appendChild(dt);
      row.appendChild(dd);
      return row;
    });
    if (confirmKv) {
      if (typeof confirmKv.replaceChildren === 'function') confirmKv.replaceChildren(...hkNodes);
      else { confirmKv.textContent = ''; for (const n of hkNodes) confirmKv.appendChild(n); }
    }
    transport.reportSize?.(byId('connection-form'));
  };

  const mountDiscoveryPickers = () => {
    destroyPickers();
    const schema = currentSpec?.schema;
    const slot = byId('discovery-fields');
    if (!isRecord(schema) || !slot) return;

    const envGetter = () => byId('conn-env').value || 'dev';
    const typeGetter = () => selectedCard?.type || '';
    const onTofuPatch = patch => {
      configPatchOverlay = deepMergeConfig(configPatchOverlay, patch);
      applyConfigPatchToValuesMap(fieldValues, patch);
    };

    if (isRecord(schema['x-database-selection'])) {
      const spec = schema['x-database-selection'];
      const picker = createDatabasePicker({
        win,
        doc,
        mode: 'create',
        spec,
        transport,
        getType: typeGetter,
        getEnv: envGetter,
        getConfig: buildLiveHelperConfig,
        getSecrets: buildLiveHelperSecrets,
        getSelected: () => fieldValues.get(spec.path),
        getLegacyValue: lp => fieldValues.get(lp),
        onChange: nextList => {
          fieldValues.set(spec.path, nextList);
          if (spec.legacyPath) fieldValues.delete(spec.legacyPath);
          dirtyFields.add(spec.path);
          clearFieldError(spec.path);
          scheduleProposeName(false);
        },
        onConfigPatch: onTofuPatch,
        onNeedsConfirmation: (conf, retryFn) => showHostKeyConfirmationBox(conf, retryFn),
      });
      slot.appendChild(picker.element);
      activePickers.push({ kind: 'database', picker });
    }

    if (isRecord(schema['x-project-selection'])) {
      const spec = schema['x-project-selection'];
      const targetField = compiledFields.find(f => f.pointer === spec.path);
      const picker = createProjectPicker({
        win,
        doc,
        spec,
        fieldTitle: targetField?.title || 'Projects',
        transport,
        getType: typeGetter,
        getEnv: envGetter,
        getConfig: buildLiveHelperConfig,
        getSecrets: buildLiveHelperSecrets,
        getTags: () => fieldValues.get(spec.path),
        onChange: nextList => {
          fieldValues.set(spec.path, nextList);
          dirtyFields.add(spec.path);
          clearFieldError(spec.path);
          scheduleProposeName(false);
        },
      });
      slot.appendChild(picker.element);
      activePickers.push({ kind: 'project', picker });
    }

    if (isRecord(schema['x-file-selection'])) {
      const spec = schema['x-file-selection'];
      const picker = createFileBrowser({
        win,
        doc,
        spec,
        transport,
        getType: typeGetter,
        getEnv: envGetter,
        getConfig: buildLiveHelperConfig,
        getSecrets: buildLiveHelperSecrets,
        getRootPath: () => fieldValues.get(spec.rootPath),
        getAllowedFiles: () => fieldValues.get(spec.path),
        onRootChange: nextRoot => {
          fieldValues.set(spec.rootPath, nextRoot);
          dirtyFields.add(spec.rootPath);
          clearFieldError(spec.rootPath);
        },
        onFilesChange: nextFiles => {
          fieldValues.set(spec.path, nextFiles);
          dirtyFields.add(spec.path);
          clearFieldError(spec.path);
        },
        onConfigPatch: onTofuPatch,
        onNeedsConfirmation: (conf, retryFn) => showHostKeyConfirmationBox(conf, retryFn),
      });
      slot.appendChild(picker.element);
      activePickers.push({ kind: 'file', picker });
    }

    slot.hidden = activePickers.length === 0;
  };

  const applyParsedConnection = parsed => {
    if (!parsed?.matched || !currentSpec) return;
    const dbSel = currentSpec.schema?.['x-database-selection'];
    const hasDbPicker = isRecord(dbSel) && typeof dbSel.path === 'string';

    const applyMatchingConfigPointers = () => {
      const knownPtrs = new Set(compiledFields.filter(f => !f.secret).map(f => f.pointer));
      for (const op of ownedDiscoveryPointers) knownPtrs.add(op);
      for (const [ptr, val] of Object.entries(parsed.configPatch || {})) {
        if (!knownPtrs.has(ptr)) continue;
        // When x-database-selection owns path + legacyPath, prefer canonical array path only.
        if (hasDbPicker && dbSel.legacyPath && ptr === dbSel.legacyPath && Object.hasOwn(parsed.configPatch, dbSel.path)) {
          fieldValues.delete(dbSel.legacyPath);
          continue;
        }
        const field = compiledFields.find(f => f.pointer === ptr);
        let adapted = Array.isArray(val) ? [...val] : val;
        if (field?.type === 'array' && typeof adapted === 'string') adapted = [adapted];
        else if (field && field.type !== 'array' && Array.isArray(adapted)) adapted = adapted[0] || '';
        fieldValues.set(ptr, adapted);
        dirtyFields.add(ptr);
        suggestionCtrl?.clearAutoFilled(ptr);
        clearFieldError(ptr);
      }
    };

    // Pass 1: apply mode/host/etc., then recompile conditional branches (e.g. MongoDB mode=uri -> /connection/uri!), then Pass 2!
    applyMatchingConfigPointers();
    syncReactiveFields();
    applyMatchingConfigPointers();

    // Route passwords/secrets strictly into secretState — NEVER into fieldValues/config!
    const secretPtrSet = new Set(compiledFields.filter(f => f.secret).map(f => f.pointer));
    for (const [ptr, secVal] of Object.entries(parsed.secretPatch || {})) {
      if (!secretPtrSet.has(ptr) || typeof secVal !== 'string' || !secVal) continue;
      secretState.set(ptr, { source: 'direct', value: secVal, path: '', selector: 'raw', key: '', ref: '' });
      dirtyFields.add(ptr);
      clearFieldError(ptr);
    }

    renderCompiledFieldSections();
    for (const p of activePickers) p.picker.sync?.();
    scheduleProposeName(true);
    suggestionCtrl?.schedule('both');
    for (const p of activePickers) {
      if (p.kind === 'database') p.picker.scheduleAutoLoad();
    }
    transport.reportSize?.(byId('connection-form'));
  };

  const totalCardCount = () => catalog.reduce((acc, g) => acc + g.cards.length, 0);

  const renderCategoryChips = () => {
    const container = byId('category-chips');
    const items = ['ALL', ...catalog.map(g => g.name)];
    const buttons = items.map(cat => {
      const btn = doc.createElement('button');
      btn.type = 'button';
      btn.className = 'grai-chip';
      btn.setAttribute('aria-pressed', String(cat === selectedCategory));
      btn.textContent = cat === 'ALL' ? `All (${totalCardCount()})` : cat;
      btn.addEventListener('click', () => {
        selectedCategory = cat;
        renderPicker();
      });
      return btn;
    });
    if (typeof container.replaceChildren === 'function') container.replaceChildren(...buttons);
    else { container.textContent = ''; for (const b of buttons) container.appendChild(b); }
  };

  const cardIconSrc = card => {
    const fileKey = card?.mark || (typeof card?.iconUrl === 'string' ? card.iconUrl.split('/').pop() : '');
    const dataUri = (fileKey && iconDataUris[fileKey]) || card?.iconDataUri || null;
    const url = card?.iconUrl || fallbackIconUrlForType(card?.type, card?.mark);
    return pickIconSrc(transport.mode, url, dataUri);
  };

  const renderPicker = () => {
    byId('catalog-count-badge').textContent = `${totalCardCount()} cards`;
    renderCategoryChips();
    const filtered = filterCatalog(catalog, searchQuery, selectedCategory);
    const matchTotal = filtered.reduce((acc, g) => acc + g.cards.length, 0);
    byId('picker-match-count').textContent = `${matchTotal} shown`;
    byId('picker-empty').hidden = matchTotal > 0 || Boolean(detectedPaste);

    const groupsEl = byId('connector-groups');
    const sections = filtered.map(group => {
      const section = doc.createElement('div');
      section.className = 'gw-stack gw-stack--sm';
      const title = doc.createElement('h3');
      title.className = 'grai-section-title';
      title.textContent = `${group.name} (${group.cards.length})`;
      section.appendChild(title);

      const grid = doc.createElement('div');
      grid.className = 'grai-picker-grid';
      for (const card of group.cards) {
        const tile = doc.createElement('button');
        tile.type = 'button';
        tile.className = 'grai-connector-tile';
        tile.setAttribute('data-connector-type', card.type);
        if (card.variant) tile.setAttribute('data-connector-variant', card.variant);
        tile.setAttribute('aria-selected', String(Boolean(selectedCard && selectedCard.type === card.type && selectedCard.variant === card.variant)));

        const headerRow = doc.createElement('div');
        headerRow.className = 'grai-connector-tile__header';
        const logo = createLogoBadge(doc, cardIconSrc(card), 'grai-logo-badge--md');
        if (logo) headerRow.appendChild(logo);
        const nameEl = doc.createElement('span');
        nameEl.className = 'grai-connector-tile__name';
        nameEl.textContent = card.name;
        headerRow.appendChild(nameEl);
        tile.appendChild(headerRow);

        if (card.description) {
          const descEl = doc.createElement('span');
          descEl.className = 'grai-connector-tile__desc';
          descEl.textContent = card.description;
          tile.appendChild(descEl);
        }

        const meta = doc.createElement('div');
        meta.className = 'grai-connector-tile__meta';
        const typeBadge = doc.createElement('span');
        typeBadge.className = 'gw-badge gw-badge--neutral gw-badge--sm';
        typeBadge.textContent = card.compatibleWith ? `${card.compatibleWith} protocol` : card.type;
        meta.appendChild(typeBadge);
        tile.appendChild(meta);

        tile.addEventListener('click', () => void selectConnector(card));
        grid.appendChild(tile);
      }
      section.appendChild(grid);
      return section;
    });
    if (typeof groupsEl.replaceChildren === 'function') groupsEl.replaceChildren(...sections);
    else { groupsEl.textContent = ''; for (const s of sections) groupsEl.appendChild(s); }
  };

  const renderSecretField = field => {
    const box = doc.createElement('div');
    box.className = 'grai-secret-box';
    box.setAttribute('data-secret-pointer', field.pointer);

    const header = doc.createElement('div');
    header.className = 'grai-row grai-row--between';
    const label = doc.createElement('label');
    label.className = 'gw-field__label';
    label.textContent = field.title;
    if (field.required) {
      const req = doc.createElement('span');
      req.className = 'gw-field__required';
      req.textContent = ' Required';
      label.appendChild(req);
    }
    const badge = doc.createElement('span');
    badge.className = 'gw-badge gw-badge--brand gw-badge--sm';
    badge.textContent = 'Secret';
    header.appendChild(label);
    header.appendChild(badge);
    box.appendChild(header);

    const state = secretState.get(field.pointer) || { source: 'direct', value: '', path: '', selector: 'raw', key: '', ref: '' };
    secretState.set(field.pointer, state);

    const modeSelect = doc.createElement('select');
    modeSelect.className = 'gw-select gw-select--sm';
    modeSelect.setAttribute('aria-label', `${field.title} source`);
    // Inside an AI host this form shares the model's MCP connection, so it offers only
    // secrets typed here (encrypted before sending). Local files, environment variables
    // and secret stores are chosen in GRAI's own page.
    const localSourcesAllowed = transport.mode === 'loopback';
    const secretSources = [['direct', 'Enter secret directly (encrypted before sending)']];
    if (localSourcesAllowed) {
      secretSources.push(
        ['file', 'Read from local file (daemon reads file directly)'],
        ['env', 'Environment variable reference'],
        ['store', 'External secret store URI (vault://, aws-sm://, gcp-sm://, azure-kv://)'],
      );
    }
    if (!secretSources.some(([val]) => val === state.source)) state.source = 'direct';
    for (const [val, txt] of secretSources) {
      const opt = doc.createElement('option');
      opt.value = val;
      opt.textContent = txt;
      if (val === state.source) opt.selected = true;
      modeSelect.appendChild(opt);
    }
    box.appendChild(modeSelect);
    if (!localSourcesAllowed) {
      const hint = doc.createElement('p');
      hint.className = 'gw-field__hint';
      hint.textContent = 'To use a local file, an environment variable or a secret store, open this form in GRAI. ';
      const openBtn = doc.createElement('button');
      openBtn.type = 'button';
      openBtn.className = 'gw-btn gw-btn--ghost gw-btn--sm';
      openBtn.textContent = 'Open in GRAI';
      openBtn.addEventListener('click', () => void openFormInGrai());
      hint.appendChild(openBtn);
      box.appendChild(hint);
    }

    const directWrap = doc.createElement('div');
    directWrap.className = 'gw-stack gw-stack--sm';
    const secretControl = field.multiline ? doc.createElement('textarea') : doc.createElement('input');
    secretControl.className = field.multiline ? 'gw-textarea gw-textarea--code' : 'gw-input gw-input--mono';
    if (!field.multiline) {
      secretControl.type = 'password';
      secretControl.setAttribute('autocomplete', 'off');
    } else {
      secretControl.rows = 3;
    }
    secretControl.placeholder = field.placeholder || `Enter ${field.title.toLowerCase()}…`;
    secretControl.setAttribute('data-field-pointer', field.pointer);
    secretControl.value = state.value;
    if (Object.hasOwn(validationErrors, field.pointer)) secretControl.setAttribute('aria-invalid', 'true');
    secretControl.addEventListener('input', () => {
      state.value = secretControl.value;
      notifyFieldMutated(field.pointer, true);
    });
    secretInputs.set(field.pointer, secretControl);
    directWrap.appendChild(secretControl);

    const fileWrap = doc.createElement('div');
    fileWrap.className = 'gw-stack gw-stack--sm';
    const pathInput = doc.createElement('input');
    pathInput.className = 'gw-input gw-input--mono';
    pathInput.type = 'text';
    pathInput.placeholder = '/absolute/path/to/.env or secret file';
    pathInput.value = state.path;
    pathInput.addEventListener('input', () => {
      state.path = pathInput.value;
      notifyFieldMutated(field.pointer, true);
    });
    const selectorRow = doc.createElement('div');
    selectorRow.className = 'grai-field-grid';
    const selSelect = doc.createElement('select');
    selSelect.className = 'gw-select gw-select--sm';
    for (const s of ['raw', 'dotenv', 'properties', 'yaml', 'json_pointer', 'pgpass']) {
      const opt = doc.createElement('option');
      opt.value = s;
      opt.textContent = `Selector: ${s}`;
      if (s === state.selector) opt.selected = true;
      selSelect.appendChild(opt);
    }
    selSelect.addEventListener('change', () => { state.selector = selSelect.value; });
    const keyInput = doc.createElement('input');
    keyInput.className = 'gw-input gw-input--mono';
    keyInput.type = 'text';
    keyInput.placeholder = 'Optional key / JSON pointer (e.g. DB_PASSWORD)';
    keyInput.value = state.key;
    keyInput.addEventListener('input', () => { state.key = keyInput.value; });
    selectorRow.appendChild(selSelect);
    selectorRow.appendChild(keyInput);
    fileWrap.appendChild(pathInput);
    fileWrap.appendChild(selectorRow);

    const refWrap = doc.createElement('div');
    refWrap.className = 'gw-stack gw-stack--sm';
    const refInput = doc.createElement('input');
    refInput.className = 'gw-input gw-input--mono';
    refInput.type = 'text';
    refInput.placeholder = state.source === 'env' ? 'ENV_VAR_NAME' : 'vault://secret/data/db#password';
    refInput.value = state.ref;
    refInput.addEventListener('input', () => {
      state.ref = refInput.value;
      notifyFieldMutated(field.pointer, true);
    });
    refWrap.appendChild(refInput);

    const syncVisibility = () => {
      directWrap.hidden = state.source !== 'direct';
      fileWrap.hidden = state.source !== 'file';
      refWrap.hidden = state.source !== 'env' && state.source !== 'store';
      refInput.placeholder = state.source === 'env' ? 'e.g. PGPASSWORD' : 'e.g. vault://secret/data/db#password';
    };
    modeSelect.addEventListener('change', () => {
      state.source = secretSources.some(([val]) => val === modeSelect.value) ? modeSelect.value : 'direct';
      syncVisibility();
    });
    syncVisibility();

    box.appendChild(directWrap);
    box.appendChild(fileWrap);
    box.appendChild(refWrap);

    const errEl = doc.createElement('p');
    errEl.className = 'gw-field__error';
    errEl.setAttribute('data-field-error-for', field.pointer);
    errEl.setAttribute('role', 'alert');
    const errMsg = validationErrors[field.pointer] || '';
    errEl.textContent = errMsg;
    errEl.hidden = !errMsg;
    box.appendChild(errEl);

    return box;
  };

  const fieldsSignature = list => list.map(f => `${f.pointer}|${f.required ? 1 : 0}|${f.secret ? 1 : 0}|${f.readOnly ? 1 : 0}|${f.sectionKey}|${f.options.map(o => `${o.value}:${o.forbidden ? 1 : 0}`).join(',')}`).join(';');

  const syncReactiveFields = (focusedPointer = null, selStart = null, selEnd = null) => {
    if (!currentSpec || !selectedCard) return;
    const env = byId('conn-env').value || 'dev';
    const nextFields = compileSchemaFields(currentSpec.schema, env, currentSpec.secretFields, fieldValues);
    if (fieldsSignature(nextFields) === fieldsSignature(compiledFields)) return;

    // Apply defaults for any newly revealed fields (without overwriting existing user values!).
    for (const f of nextFields) {
      if (f.secret || fieldValues.has(f.pointer)) continue;
      const presetVal = isRecord(selectedCard.presetConfig) ? getByPath(selectedCard.presetConfig, f.path) : undefined;
      if (presetVal !== undefined) fieldValues.set(f.pointer, presetVal);
      else if (f.defaultValue !== undefined) fieldValues.set(f.pointer, f.defaultValue);
    }

    // Recompile once after applying newly revealed defaults (e.g. sshTunnel.credentials.method default -> privateKeyPath!).
    compiledFields = compileSchemaFields(currentSpec.schema, env, currentSpec.secretFields, fieldValues);
    for (const f of compiledFields) {
      if (f.secret || fieldValues.has(f.pointer)) continue;
      const presetVal = isRecord(selectedCard.presetConfig) ? getByPath(selectedCard.presetConfig, f.path) : undefined;
      if (presetVal !== undefined) fieldValues.set(f.pointer, presetVal);
      else if (f.defaultValue !== undefined) fieldValues.set(f.pointer, f.defaultValue);
    }

    // Keep collapsible section open if the user just typed into it.
    if (focusedPointer) {
      const targetField = compiledFields.find(f => f.pointer === focusedPointer);
      if (targetField?.sectionCollapsed) sectionOpenState.set(targetField.sectionKey, true);
    }

    renderCompiledFieldSections();

    if (focusedPointer) {
      const nextEl = doc.querySelector(`[data-field-pointer="${focusedPointer}"]`);
      if (nextEl && typeof nextEl.focus === 'function') {
        nextEl.focus();
        if (typeof nextEl.setSelectionRange === 'function' && typeof selStart === 'number') {
          try { nextEl.setSelectionRange(selStart, selEnd ?? selStart); } catch { /* ignore non-text inputs */ }
        }
      }
    }
    transport.reportSize?.(byId('connection-form'));
  };

  const renderStandardField = field => {
    const wrap = doc.createElement('div');
    wrap.className = 'gw-field';
    const current = fieldValues.get(field.pointer);
    const hasErr = Object.hasOwn(validationErrors, field.pointer);

    if (field.type === 'boolean' && field.options.length === 0) {
      const row = doc.createElement('label');
      row.className = 'grai-checkbox-row';
      const input = doc.createElement('input');
      input.type = 'checkbox';
      input.checked = Boolean(current);
      input.disabled = field.readOnly;
      input.setAttribute('data-field-pointer', field.pointer);
      if (hasErr) input.setAttribute('aria-invalid', 'true');
      input.addEventListener('change', () => {
        fieldValues.set(field.pointer, input.checked);
        notifyFieldMutated(field.pointer, false);
        syncReactiveFields(field.pointer);
      });
      const text = doc.createElement('span');
      text.textContent = field.title;
      row.appendChild(input);
      row.appendChild(text);
      wrap.appendChild(row);

      const errEl = doc.createElement('p');
      errEl.className = 'gw-field__error';
      errEl.setAttribute('data-field-error-for', field.pointer);
      errEl.setAttribute('role', 'alert');
      errEl.textContent = validationErrors[field.pointer] || '';
      errEl.hidden = !hasErr;
      wrap.appendChild(errEl);

      if (field.forbiddenEnv) {
        const lockHint = doc.createElement('p');
        lockHint.className = 'gw-field__hint';
        lockHint.textContent = `${field.title} isn't allowed on ${byId('conn-env').value || 'dev'}.`;
        wrap.appendChild(lockHint);
      } else if (field.description) {
        const hint = doc.createElement('p');
        hint.className = 'gw-field__hint';
        hint.textContent = field.description;
        wrap.appendChild(hint);
      }
      return wrap;
    }

    const label = doc.createElement('label');
    label.className = 'gw-field__label';
    label.textContent = field.unit ? `${field.title} (${field.unit})` : field.title;
    if (field.required) {
      const req = doc.createElement('span');
      req.className = 'gw-field__required';
      req.textContent = ' Required';
      label.appendChild(req);
    }
    wrap.appendChild(label);

    let controlEl = null;
    if (field.options.length > 0) {
      const select = doc.createElement('select');
      select.className = 'gw-select';
      select.disabled = field.readOnly;
      select.setAttribute('data-field-pointer', field.pointer);
      if (hasErr) select.setAttribute('aria-invalid', 'true');
      const curEnv = byId('conn-env').value || 'dev';
      for (const optDef of field.options) {
        const opt = doc.createElement('option');
        opt.value = String(optDef.value);
        opt.textContent = optDef.forbidden ? `${optDef.label} (not allowed on ${curEnv})` : optDef.label;
        if (optDef.forbidden) opt.disabled = true;
        if (String(optDef.value) === String(current ?? field.defaultValue ?? '')) opt.selected = true;
        select.appendChild(opt);
      }
      select.addEventListener('change', () => {
        const matched = field.options.find(o => String(o.value) === select.value);
        fieldValues.set(field.pointer, matched ? matched.value : select.value);
        notifyFieldMutated(field.pointer, false);
        syncReactiveFields(field.pointer);
      });
      controlEl = select;
      wrap.appendChild(select);
    } else if (field.type === 'array') {
      const input = doc.createElement('input');
      input.className = 'gw-input gw-input--mono';
      input.type = 'text';
      input.disabled = field.readOnly;
      input.placeholder = field.placeholder || 'Comma-separated values';
      input.value = Array.isArray(current) ? current.join(', ') : '';
      input.setAttribute('data-field-pointer', field.pointer);
      if (hasErr) input.setAttribute('aria-invalid', 'true');
      input.addEventListener('input', () => {
        const parsed = input.value.split(',').map(s => s.trim()).filter(Boolean);
        fieldValues.set(field.pointer, parsed);
        notifyFieldMutated(field.pointer, false);
        syncReactiveFields(field.pointer, input.selectionStart, input.selectionEnd);
      });
      controlEl = input;
      wrap.appendChild(input);
    } else if (field.multiline) {
      const area = doc.createElement('textarea');
      area.className = 'gw-textarea gw-textarea--code';
      area.rows = 3;
      area.disabled = field.readOnly;
      area.placeholder = field.placeholder;
      area.value = current !== undefined && current !== null ? String(current) : '';
      area.setAttribute('data-field-pointer', field.pointer);
      if (hasErr) area.setAttribute('aria-invalid', 'true');
      area.addEventListener('input', () => {
        fieldValues.set(field.pointer, area.value);
        notifyFieldMutated(field.pointer, false);
        syncReactiveFields(field.pointer, area.selectionStart, area.selectionEnd);
      });
      controlEl = area;
      wrap.appendChild(area);
    } else {
      const input = doc.createElement('input');
      input.className = field.type === 'integer' || field.type === 'number' ? 'gw-input gw-input--mono' : 'gw-input';
      input.type = field.type === 'integer' || field.type === 'number' ? 'number' : 'text';
      input.disabled = field.readOnly;
      input.placeholder = field.placeholder;
      input.value = current !== undefined && current !== null ? String(current) : '';
      input.setAttribute('data-field-pointer', field.pointer);
      if (hasErr) input.setAttribute('aria-invalid', 'true');
      input.addEventListener('input', () => {
        if (field.type === 'integer' || field.type === 'number') {
          const trimmed = input.value.trim();
          const n = Number(trimmed);
          fieldValues.set(field.pointer, trimmed === '' ? '' : (Number.isFinite(n) ? n : trimmed));
        } else {
          fieldValues.set(field.pointer, input.value);
        }
        notifyFieldMutated(field.pointer, false);
        syncReactiveFields(field.pointer, input.selectionStart, input.selectionEnd);
      });
      input.addEventListener('blur', () => {
        suggestionCtrl?.applySchemeCompletionOnBlur(field.pointer);
      });
      controlEl = input;
      wrap.appendChild(input);
    }

    const errEl = doc.createElement('p');
    errEl.className = 'gw-field__error';
    errEl.setAttribute('data-field-error-for', field.pointer);
    errEl.setAttribute('role', 'alert');
    errEl.textContent = validationErrors[field.pointer] || '';
    errEl.hidden = !hasErr;
    wrap.appendChild(errEl);

    const autoHint = doc.createElement('p');
    autoHint.className = 'gw-field__hint grai-autofill-hint';
    autoHint.setAttribute('data-autofill-hint', field.pointer);
    const autoMeta = suggestionCtrl?.getAutoFilled(field.pointer);
    autoHint.textContent = autoMeta?.source ? `Filled in from ${autoMeta.source}.` : '';
    autoHint.hidden = !autoMeta?.source;
    wrap.appendChild(autoHint);

    if (field.options.length === 0) {
      const suggSlot = doc.createElement('div');
      suggSlot.setAttribute('data-suggestion-slot', field.pointer);
      if (suggestionCtrl) {
        const suggEl = suggestionCtrl.renderFieldSuggestions(field.pointer, current, field.type === 'array', pickedVal => {
          if (field.type === 'array') {
            const prev = Array.isArray(fieldValues.get(field.pointer)) ? fieldValues.get(field.pointer) : [];
            const next = [...new Set([...prev, pickedVal])];
            fieldValues.set(field.pointer, next);
            if (controlEl) controlEl.value = next.join(', ');
          } else {
            const nextVal = (field.type === 'integer' || field.type === 'number') ? Number(pickedVal) : pickedVal;
            fieldValues.set(field.pointer, nextVal);
            if (controlEl) controlEl.value = String(nextVal);
          }
          notifyFieldMutated(field.pointer, false);
          syncReactiveFields(field.pointer);
          updateSuggestionsInPlace(suggestionCtrl.getState());
        });
        if (suggEl) {
          suggSlot.appendChild(suggEl);
          if (controlEl && suggEl.datalistId && controlEl.tagName === 'INPUT') {
            controlEl.setAttribute('list', suggEl.datalistId);
          }
        }
      }
      wrap.appendChild(suggSlot);
    }

    if (field.description) {
      const hint = doc.createElement('p');
      hint.className = 'gw-field__hint';
      hint.textContent = field.description;
      wrap.appendChild(hint);
    }
    return wrap;
  };

  const renderCompiledFieldSections = () => {
    secretInputs.clear();
    const mainContainer = byId('dynamic-fields');
    const advContainer = byId('advanced-fields');
    const mainSections = new Map();
    const advNodes = [];

    for (const field of compiledFields) {
      if (ownedDiscoveryPointers.has(field.pointer)) continue;
      if (field.advanced) {
        advNodes.push(field.secret ? renderSecretField(field) : renderStandardField(field));
        continue;
      }
      const key = field.sectionKey || 'configuration';
      if (!mainSections.has(key)) {
        mainSections.set(key, {
          key,
          title: field.section || 'Configuration',
          description: field.sectionDescription || '',
          collapsed: Boolean(field.sectionCollapsed),
          fields: [],
        });
      }
      mainSections.get(key).fields.push(field);
    }

    const mainNodes = [];
    for (const sec of mainSections.values()) {
      if (sec.collapsed) {
        const details = doc.createElement('details');
        details.className = 'grai-details';
        details.setAttribute('data-section-key', sec.key);
        const isActiveHostSection = OPTIONAL_HOST_SECTIONS.has(sec.key)
          && isNonEmptyString(fieldValues.get(`/${sec.key}/host`), 255);
        const shouldOpen = sectionOpenState.get(sec.key) === true || isActiveHostSection;
        details.open = shouldOpen;
        if (shouldOpen) details.setAttribute('open', '');
        details.addEventListener('toggle', () => {
          sectionOpenState.set(sec.key, Boolean(details.open));
        });

        const summary = doc.createElement('summary');
        summary.textContent = sec.title;
        details.appendChild(summary);

        const body = doc.createElement('div');
        body.className = 'gw-stack';
        if (sec.description) {
          const desc = doc.createElement('p');
          desc.className = 'grai-muted';
          desc.textContent = sec.description;
          body.appendChild(desc);
        }
        for (const f of sec.fields) {
          body.appendChild(f.secret ? renderSecretField(f) : renderStandardField(f));
        }
        details.appendChild(body);
        mainNodes.push(details);
      } else {
        const group = doc.createElement('section');
        group.className = 'grai-section-group gw-stack gw-stack--sm';
        group.setAttribute('data-section-key', sec.key);
        if (mainSections.size > 1 && sec.title) {
          const heading = doc.createElement('h3');
          heading.className = 'grai-section-title';
          heading.textContent = sec.title;
          group.appendChild(heading);
        }
        for (const f of sec.fields) {
          group.appendChild(f.secret ? renderSecretField(f) : renderStandardField(f));
        }
        mainNodes.push(group);
      }
    }

    if (typeof mainContainer.replaceChildren === 'function') mainContainer.replaceChildren(...mainNodes);
    else { mainContainer.textContent = ''; for (const n of mainNodes) mainContainer.appendChild(n); }

    if (typeof advContainer.replaceChildren === 'function') advContainer.replaceChildren(...advNodes);
    else { advContainer.textContent = ''; for (const n of advNodes) advContainer.appendChild(n); }

    byId('advanced-section').hidden = advNodes.length === 0;
  };

  const initSuggestionController = () => {
    suggestionCtrl?.destroy();
    suggestionCtrl = createSuggestionController({
      win,
      doc,
      mode: 'create',
      transport,
      getType: () => selectedCard?.type || '',
      getEnv: () => byId('conn-env').value || 'dev',
      getConfig: buildLiveHelperConfig,
      getSecrets: buildLiveHelperSecrets,
      isFieldDirty: ptr => dirtyFields.has(ptr),
      getFieldValue: ptr => fieldValues.get(ptr),
      getFieldDefault: ptr => compiledFields.find(f => f.pointer === ptr)?.defaultValue,
      setFieldValue: (ptr, val) => {
        fieldValues.set(ptr, val);
      },
      onUpdate: updateSuggestionsInPlace,
    });
    const notesSlot = byId('helper-notes-slot');
    if (notesSlot) clearNode(notesSlot);
  };

  const renderSchemaForm = (schema, secretFields, presetConfig) => {
    const env = byId('conn-env').value || 'dev';
    fieldValues.clear();
    dirtyFields.clear();
    secretInputs.clear();
    sectionOpenState.clear();
    validationErrors = {};
    configPatchOverlay = {};
    pendingConfirmation = null;
    pendingTrustRetry = null;
    ownedDiscoveryPointers = getDiscoveryOwnedPointers(schema);

    if (isRecord(presetConfig)) {
      applyConfigPatchToValuesMap(fieldValues, presetConfig);
    }

    // Two-pass compile so initial schema defaults (like credentials.method) activate their conditional branches.
    compiledFields = compileSchemaFields(schema, env, secretFields, fieldValues);
    for (const f of compiledFields) {
      if (f.secret || fieldValues.has(f.pointer)) continue;
      if (f.defaultValue !== undefined) fieldValues.set(f.pointer, f.defaultValue);
    }
    compiledFields = compileSchemaFields(schema, env, secretFields, fieldValues);
    for (const f of compiledFields) {
      if (f.secret || fieldValues.has(f.pointer)) continue;
      if (f.defaultValue !== undefined) fieldValues.set(f.pointer, f.defaultValue);
    }

    initSuggestionController();
    renderCompiledFieldSections();
    mountDiscoveryPickers();
    suggestionCtrl?.schedule('local');
    syncQuickPastePlaceholder();
  };

  const ensureTicket = async () => {
    if (transport.getTicket() && transport.getEphemeralPublicKey()) return;
    if (!transport.hasServerTools()) return;
    if (transport.mode === 'mcp-app') {
      const res = await transport.callTool('connection_form_ticket', {
        type: selectedCard?.type || '',
      });
      const data = isRecord(res?.structuredContent) ? res.structuredContent : res;
      if (isRecord(data)) {
        if (typeof data.ticket === 'string') transport.setTicket(data.ticket);
        if (isRecord(data.ephemeralPublicKey)) transport.setEphemeralPublicKey(data.ephemeralPublicKey);
      }
    } else {
      const data = await transport.requestHttp('POST', '/api/form-tickets', { type: selectedCard?.type || '' });
      if (isRecord(data)) {
        if (typeof data.ticket === 'string') transport.setTicket(data.ticket);
        if (isRecord(data.ephemeralPublicKey)) transport.setEphemeralPublicKey(data.ephemeralPublicKey);
      }
    }
    updateSecurityBadge();
  };

  let selection = 0;
  let packageTimer = null;
  let packagePending = false;
  const clearSelection = () => {
    selection++;
    suggestionCtrl?.destroy();
    suggestionCtrl = null;
    destroyPickers();
    if (nameTimer !== null) win.clearTimeout(nameTimer);
    nameTimer = null;
    if (packageTimer !== null) win.clearTimeout(packageTimer);
    packageTimer = null;
    packagePending = false;
    byId('package-panel').hidden = true;
  };

  // Only an explicit selection may request bytes. Polls carry no form
  // values and never trigger a connection test, including on completion.
  const watchPackage = async (id, start) => {
    if (transport.mode !== 'loopback' || destroyed || !selectedCard || id !== selection) return;
    const panel = byId('package-panel');
    const label = byId('package-status');
    const retry = byId('package-retry');
    if (start) {
      packagePending = true;
      setBusy(busy);
      retry.hidden = true;
      label.textContent = 'Checking connector package…';
      panel.hidden = false;
    }
    let result;
    try {
      const path = `/api/connector-types/${encodeURIComponent(selectedCard.type)}/package`;
      result = await transport.requestHttp(start ? 'POST' : 'GET', path);
    } catch {
      result = { state: 'failed' };
    }
    if (destroyed || id !== selection) return;
    const state = result?.state;
    packagePending = state === 'pending' || state === 'downloading';
    setBusy(busy);
    if (packagePending) {
      const percent = result.total > 0 ? Math.min(100, Math.floor(100 * result.received / result.total)) : 0;
      label.textContent = state === 'pending' ? 'Preparing connector download…'
        : percent === 100 ? 'Checking connector dependencies…'
        : percent > 0 ? `Downloading connector… ${percent}%` : 'Downloading connector…';
      packageTimer = win.setTimeout(() => void watchPackage(id, false), 800);
    } else if (state === 'failed' || state === 'missing') {
      label.textContent = 'Connector download incomplete. Check your network and retry.';
      retry.hidden = false;
    } else {
      panel.hidden = state !== 'cached' && state !== 'active';
      label.textContent = state === 'active' ? 'Connector ready.' : 'Connector downloaded. It will start on first use.';
    }
  };
  const retryPackage = () => void watchPackage(selection, true);

  const selectConnector = async (card, parsedPasteToApply = null, explicit = true) => {
    clearSelection();
    const id = selection;
    selectedCard = card;
    currentSpec = null;
    secretState.clear();
    nameTouched = false;
    validationErrors = {};
    showError('');
    showSuccess('');
    setNameError(null);
    byId('test-result-box').hidden = true;
    const qpIn = byId('quick-paste-input');
    const qpSt = byId('quick-paste-status');
    if (qpIn) qpIn.value = '';
    if (qpSt) { qpSt.textContent = ''; qpSt.hidden = true; }
    syncQuickPastePlaceholder();

    byId('picker-step').hidden = true;
    byId('config-step').hidden = false;
    byId('form-footer').hidden = false;
    const selLogoSlot = byId('selected-connector-logo');
    if (selLogoSlot) {
      const logo = createLogoBadge(doc, cardIconSrc(card), 'grai-logo-badge--lg');
      if (typeof selLogoSlot.replaceChildren === 'function') selLogoSlot.replaceChildren(...(logo ? [logo] : []));
      else { selLogoSlot.textContent = ''; if (logo) selLogoSlot.appendChild(logo); }
      selLogoSlot.hidden = !logo;
    }
    byId('selected-connector-title').textContent = card.name;
    const baseBadge = byId('selected-connector-base');
    baseBadge.hidden = !card.compatibleWith;
    if (card.compatibleWith) baseBadge.textContent = `Uses ${card.compatibleWith} connector`;
    byId('selected-connector-desc').textContent = card.description;
    if (explicit && card.type !== 'mcp-server') void watchPackage(id, true);

    const baseSlug = slugifyName(card.variant || card.type) || 'conn';
    byId('conn-name').value = `${baseSlug}-dev`;
    const hintEl = byId('conn-name-hint');
    if (hintEl) {
      hintEl.textContent = 'Lowercase letters, digits, and dashes.';
      hintEl.className = 'gw-field__hint';
    }

    let schema = fallbackSchemaForType(card.type);
    let secretFields = [];
    if (transport.hasServerTools()) {
      try {
        const env = byId('conn-env').value || 'dev';
        const res = transport.mode === 'loopback'
          ? await transport.requestHttp('GET', `/api/connector-types/${encodeURIComponent(card.type)}/form?env=${encodeURIComponent(env)}`)
          : await transport.callTool('connection_form_schema', { type: card.type, env });
        if (destroyed || id !== selection) return;
        const data = isRecord(res?.structuredContent) ? res.structuredContent : res;
        if (isRecord(data) && isRecord(data.schema)) {
          schema = data.schema;
          secretFields = Array.isArray(data.secretFields) ? data.secretFields : [];
        }
        if (isRecord(data)) {
          if (typeof data.ticket === 'string') transport.setTicket(data.ticket);
          if (isRecord(data.ephemeralPublicKey)) transport.setEphemeralPublicKey(data.ephemeralPublicKey);
          updateSecurityBadge();
        }
      } catch {
        // Fallback schema keeps form responsive when offline or in preview mode.
      }
    }
    if (destroyed || id !== selection) return;
    currentSpec = { schema, secretFields };
    setBusy(busy);
    renderSchemaForm(schema, secretFields, card.presetConfig);
    syncQuickPastePlaceholder();
    if (parsedPasteToApply?.matched) {
      applyParsedConnection(parsedPasteToApply);
      if (qpSt) {
        qpSt.textContent = `Applied ${parsedPasteToApply.label}: ${parsedPasteToApply.summary}.`;
        qpSt.hidden = false;
      }
    }
  };

  const setBusy = nextBusy => {
    busy = nextBusy;
    byId('test-connection-button').disabled = busy || !currentSpec || packagePending;
    byId('save-connection-button').disabled = busy || !currentSpec;
    byId('test-connection-button').setAttribute('aria-busy', String(busy));
    byId('save-connection-button').setAttribute('aria-busy', String(busy));
  };

  const renderTestResult = outcome => {
    const box = byId('test-result-box');
    const alert = byId('test-result-alert');
    const summary = byId('test-result-summary');
    const details = byId('test-result-details');
    const confirmBox = byId('host-key-confirm-box');
    const confirmText = byId('host-key-confirm-text');
    const confirmKv = byId('host-key-confirm-kv');
    box.hidden = false;

    // Persist any TOFU auto-trusted host-key patch into form state so Save & Connect pins it automatically!
    if (isRecord(outcome?.autoTrustedConfigPatch)) {
      configPatchOverlay = deepMergeConfig(configPatchOverlay, outcome.autoTrustedConfigPatch);
      applyConfigPatchToValuesMap(fieldValues, outcome.autoTrustedConfigPatch);
    }

    const ok = outcome?.ok === true;
    const needsConfirm = !ok && isRecord(outcome?.needsConfirmation);
    // Inside an AI app GRAI leaves out what only the person may confirm, and does not test
    // a connection that uses this computer: the person finishes those in GRAI's page.
    const needsPerson = !ok && outcome?.needsPerson === true;
    const finishInGrai = transport.mode !== 'loopback'
      && (needsPerson || (needsConfirm && !isRecord(outcome.needsConfirmation.configPatch)));
    pendingConfirmation = needsConfirm ? outcome.needsConfirmation : (finishInGrai ? { kind: 'needs-person' } : null);
    pendingTrustRetry = needsConfirm && !finishInGrai ? (() => void submit('test')) : null;

    alert.className = `gw-alert ${ok ? 'gw-alert--success' : (needsConfirm || finishInGrai ? 'gw-alert--warning' : 'gw-alert--danger')}`;
    summary.textContent = ok
      ? `Connection succeeded${outcome.latencyMs !== undefined ? ` in ${outcome.latencyMs} ms` : ''}${outcome.serverVersion ? ` (${outcome.serverVersion})` : ''}.`
      : needsConfirm
        ? (outcome.needsConfirmation.text || 'SSH host key verification required before connecting.')
        : (outcome?.error?.message || outcome?.message || 'Connection test failed.');

    if (confirmBox) {
      confirmBox.hidden = !(needsConfirm || finishInGrai);
      setConfirmationBoxMode(finishInGrai);
      if (finishInGrai) {
        if (confirmText) {
          confirmText.textContent = needsPerson
            ? 'Only you can allow a connection to use this computer. Open in GRAI shows this form in your browser: test and save it there.'
            : 'Only you can confirm this, in GRAI\'s page. Save the connection, approve it in GRAI, then confirm it on the connection\'s page, or open this form in GRAI.';
        }
        const access = Array.isArray(outcome?.localAccess) ? outcome.localAccess.filter(a => isRecord(a) && typeof a.what === 'string') : [];
        const accessNodes = access.slice(0, 12).map(a => {
          const row = doc.createElement('div');
          row.className = 'gw-kv__row';
          const dt = doc.createElement('dt');
          dt.className = 'gw-kv__key';
          dt.textContent = 'Uses this computer';
          const dd = doc.createElement('dd');
          dd.className = 'gw-kv__value';
          dd.textContent = a.what;
          row.appendChild(dt);
          row.appendChild(dd);
          return row;
        });
        if (confirmKv) {
          if (typeof confirmKv.replaceChildren === 'function') confirmKv.replaceChildren(...accessNodes);
          else { confirmKv.textContent = ''; for (const n of accessNodes) confirmKv.appendChild(n); }
        }
      } else if (needsConfirm) {
        const conf = outcome.needsConfirmation;
        const data = isRecord(conf.data) ? conf.data : {};
        if (confirmText) confirmText.textContent = conf.text || 'Compare this host key fingerprint with your SSH server, then click Trust host key & re-test.';
        const hkRows = [];
        if (data.host) hkRows.push(['Host', data.port ? `${data.host}:${data.port}` : String(data.host)]);
        if (data.keyType) hkRows.push(['Key type', String(data.keyType)]);
        if (data.fingerprint) hkRows.push(['SHA-256 fingerprint', String(data.fingerprint)]);
        const hkNodes = hkRows.map(([k, v]) => {
          const row = doc.createElement('div');
          row.className = 'gw-kv__row';
          const dt = doc.createElement('dt');
          dt.className = 'gw-kv__key';
          dt.textContent = k;
          const dd = doc.createElement('dd');
          dd.className = 'gw-kv__value gw-mono';
          dd.textContent = v;
          row.appendChild(dt);
          row.appendChild(dd);
          return row;
        });
        if (confirmKv) {
          if (typeof confirmKv.replaceChildren === 'function') confirmKv.replaceChildren(...hkNodes);
          else { confirmKv.textContent = ''; for (const n of hkNodes) confirmKv.appendChild(n); }
        }
      }
    }

    const rows = [];
    if (outcome?.identity) rows.push(['Identity', outcome.identity]);
    if (outcome?.serverVersion) rows.push(['Server version', outcome.serverVersion]);
    if (outcome?.permissions?.level) rows.push(['Permissions', outcome.permissions.level]);
    if (Array.isArray(outcome?.autoTrustedHostKeys)) {
      for (const tk of outcome.autoTrustedHostKeys) {
        if (!isRecord(tk)) continue;
        const hostLabel = tk.host ? (tk.port ? `${tk.host}:${tk.port}` : tk.host) : 'SSH server';
        rows.push(['Auto-trusted SSH host key (TOFU)', `${hostLabel}${tk.keyType ? ` · ${tk.keyType}` : ''}${tk.fingerprint ? ` · ${tk.fingerprint}` : ''}`]);
      }
    }
    if (Array.isArray(outcome?.checks)) {
      for (const c of outcome.checks) {
        rows.push([c.name || 'Check', `${c.ok ? 'OK' : 'Failed'}${c.detail ? ` — ${c.detail}` : ''}`]);
      }
    }
    details.hidden = rows.length === 0;
    const nodes = rows.map(([k, v]) => {
      const row = doc.createElement('div');
      row.className = 'gw-kv__row';
      const dt = doc.createElement('dt');
      dt.className = 'gw-kv__key';
      dt.textContent = k;
      const dd = doc.createElement('dd');
      dd.className = 'gw-kv__value';
      dd.textContent = String(v);
      row.appendChild(dt);
      row.appendChild(dd);
      return row;
    });
    if (typeof details.replaceChildren === 'function') details.replaceChildren(...nodes);
    else { details.textContent = ''; for (const n of nodes) details.appendChild(n); }
    transport.reportSize?.(byId('connection-form'));
  };

  const clearDirectSecretsFromDom = () => {
    for (const [ptr, input] of secretInputs.entries()) {
      input.value = '';
      const st = secretState.get(ptr);
      if (st) st.value = '';
    }
  };

  const submit = async action => {
    if (!selectedCard || !currentSpec || busy || destroyed || (action === 'test' && packagePending)) return;
    showError('');
    showSuccess('');
    const name = byId('conn-name').value.trim();
    const env = byId('conn-env').value || 'dev';
    const endpoint = 'default';

    const nameErr = validateConnectionName(name);
    const valRes = validateSchemaFields({
      schema: currentSpec?.schema,
      fields: compiledFields,
      values: fieldValues,
      secretState,
      env,
    });
    if (nameErr || !valRes.valid) {
      applyValidationFeedback(valRes, nameErr);
      return;
    }
    validationErrors = {};
    setNameError(null);
    syncInlineErrorsDom();

    setBusy(true);
    try {
      await ensureTicket();
      const { config, secrets, missingRequired } = await buildSubmissionPayload({
        fields: compiledFields,
        values: fieldValues,
        secretState,
        mode: transport.mode,
        daemonPublicKeyJwk: transport.getEphemeralPublicKey(),
        ticketId: transport.getTicket(),
        configPatchOverlay,
        cryptoImpl: win.crypto ?? globalThis.crypto,
      });
      if (missingRequired.length > 0) {
        showError(`Please fill required fields: ${missingRequired.join(', ')}.`, 'Check the connection settings');
        return;
      }

      const payload = {
        name,
        type: selectedCard.type,
        variant: selectedCard.variant,
        env,
        endpoint,
        config,
        secrets,
        ...(transport.getTicket() ? { ticket: transport.getTicket() } : {}),
      };

      if (action === 'test') {
        const res = transport.mode === 'loopback'
          ? await transport.requestHttp('POST', '/api/connections/test', payload)
          : await transport.callTool('connection_form_test', payload);
        if (res?.isError === true) throw new Error('Connection test failed.');
        const outcome = isRecord(res?.structuredContent) ? res.structuredContent : res;
        // One-time ticket consumed; clear local ticket so Save fetches a fresh one unless server sent nextTicket.
        if (isRecord(outcome) && typeof outcome.nextTicket === 'string') {
          transport.setTicket(outcome.nextTicket);
        } else {
          transport.setTicket('');
        }
        if (isRecord(outcome) && isRecord(outcome.ephemeralPublicKey)) {
          transport.setEphemeralPublicKey(outcome.ephemeralPublicKey);
        }
        updateSecurityBadge();
        renderTestResult(outcome);
      } else {
        const res = transport.mode === 'loopback'
          ? await transport.requestHttp('POST', '/api/connections', payload)
          : await transport.callTool('connection_form_save', payload);
        if (res?.isError === true) throw new Error('Could not save connection.');
        const saved = isRecord(res?.structuredContent) ? res.structuredContent : res;
        transport.setTicket('');
        updateSecurityBadge();
        clearDirectSecretsFromDom();
        takenNames.add(name.toLowerCase());
        const crHandle = isRecord(saved) && typeof saved.changeRequestHandle === 'string' ? saved.changeRequestHandle : null;
        if (crHandle && transport.mode !== 'loopback') {
          // Saving from an AI host waits for the person's approval in GRAI: open it there.
          let opened = false;
          try {
            const openRes = await transport.callTool('approval_card_action', { handle: crHandle, action: 'open' });
            opened = openRes?.isError !== true;
          } catch {
            opened = false;
          }
          showSuccess(opened
            ? `Connection "${name}" waits for your approval. GRAI opened the request in your browser: approve it there. Credentials were stored encrypted.`
            : `Connection "${name}" waits for your approval in GRAI (${crHandle}). Run \`grai open approvals\` to approve it. Credentials were stored encrypted.`);
        } else {
          showSuccess(crHandle
            ? `Connection "${name}" queued for change approval (${crHandle}). Credentials were stored encrypted.`
            : `Connection "${name}" (${selectedCard.name}) saved and connected.`);
        }
      }
    } catch (failure) {
      showError(failure?.message || 'Could not complete connection request.');
    } finally {
      setBusy(false);
    }
  };

  const openFormInGrai = async (doneText = 'GRAI opened this form in your browser. Choose the local file, variable or secret store there.') => {
    try {
      const res = await transport.callTool('open_in_grai', { screen: 'connect', type: selectedCard?.type || '' });
      if (res?.isError === true) throw new Error('GRAI could not open the form. Run `grai open connect` in a terminal.');
      showSuccess(doneText);
    } catch (failure) {
      showError(failure?.message || 'GRAI could not open the form.');
    }
  };

  const applyIncomingData = raw => {
    const data = isRecord(raw?.structuredContent) ? raw.structuredContent : raw;
    if (!isRecord(data)) return;
    if (typeof data.ticket === 'string') transport.setTicket(data.ticket);
    if (isRecord(data.ephemeralPublicKey)) transport.setEphemeralPublicKey(data.ephemeralPublicKey);
    if (isRecord(data.iconDataUris)) iconDataUris = { ...iconDataUris, ...data.iconDataUris };
    if (Array.isArray(data.existingNames)) {
      for (const n of data.existingNames) {
        if (typeof n === 'string' && n.trim()) takenNames.add(n.trim().toLowerCase());
      }
    }
    if ((Array.isArray(data.connectors) && data.connectors.length > 0) || (Array.isArray(data.cards) && data.cards.length > 0)) {
      catalog = buildConnectorCatalog(data.connectors, data.cards);
      renderPicker();
    } else if (isRecord(data.iconDataUris)) {
      renderPicker();
    }
    updateSecurityBadge();
    if (isNonEmptyString(data.preselectType, 64)) {
      const target = catalog.flatMap(g => g.cards).find(
        c => c.type === data.preselectType && (data.preselectVariant ? c.variant === data.preselectVariant : !c.variant),
      );
      if (target) void selectConnector(target, null, false);
    }
  };

  // GRAI's page carries no catalog, names or form ticket: they come from GRAI's API, which
  // needs the session's token from this origin's storage. The form gets a ticket when a
  // connector's form opens (its schema answer) or before it is tested or saved.
  const loadFromApi = async preselectType => {
    let catalogData;
    try {
      catalogData = await transport.requestHttp('GET', '/api/catalog');
    } catch (failure) {
      if (!destroyed) showError(failure?.message || 'GRAI did not answer.', 'Could not load the connectors');
      return;
    }
    if (destroyed) return;
    let names = [];
    try {
      const list = await transport.requestHttp('GET', '/api/connections');
      names = (Array.isArray(list?.items) ? list.items : []).map(c => c?.name).filter(n => typeof n === 'string');
    } catch {
      // The names only steer the proposed connection name; GRAI refuses a name in use.
    }
    if (destroyed) return;
    applyIncomingData({
      connectors: Array.isArray(catalogData?.types) ? catalogData.types : [],
      cards: Array.isArray(catalogData?.cards) ? catalogData.cards : [],
      existingNames: names,
      ...(isNonEmptyString(preselectType, 64) ? { preselectType } : {}),
    });
  };

  const transport = createTransport(win, {
    ...options,
    appInfo: { name: 'GRAI connection form', version: '0.7.1' },
    displayModes: ['inline', 'fullscreen'],
    onReady({ mode, bootstrap }) {
      updateSecurityBadge();
      transport.observeSize(byId('connection-form'));
      if (mode === 'loopback' && bootstrap?.initialData === undefined) {
        void loadFromApi(bootstrap?.preselectType);
      }
    },
    onInitialData: applyIncomingData,
    onToolResult: applyIncomingData,
    onError(failure) {
      showError(failure?.message || 'Unable to connect to host.');
    },
    onDestroy() {
      destroy();
    },
  });

  const updatePasteDetectCard = raw => {
    const parsed = parseConnectionString(raw);
    const card = byId('paste-detect-card');
    if (parsed.matched && card) {
      detectedPaste = parsed;
      const typeEl = byId('paste-detect-type');
      const sumEl = byId('paste-detect-summary');
      const btn = byId('paste-detect-use-btn');
      if (typeEl) typeEl.textContent = parsed.label;
      if (sumEl) sumEl.textContent = parsed.summary;
      if (btn) btn.textContent = `Use ${parsed.label} settings →`;
      card.hidden = false;
    } else {
      detectedPaste = null;
      if (card) card.hidden = true;
    }
  };

  const onSearch = () => {
    searchQuery = byId('connector-search').value;
    updatePasteDetectCard(searchQuery);
    renderPicker();
  };

  const onSearchPaste = ev => {
    const pasted = ev?.clipboardData?.getData?.('text') || '';
    if (pasted) {
      const parsed = parseConnectionString(pasted);
      if (parsed.matched) {
        updatePasteDetectCard(pasted);
      }
    }
  };

  const onUseDetectedPaste = () => {
    if (!detectedPaste?.matched) return;
    const paste = detectedPaste;
    const allCards = catalog.flatMap(g => g.cards);
    const target = (paste.variant && allCards.find(c => c.type === paste.type && c.variant === paste.variant))
      || allCards.find(c => c.type === paste.type && !c.variant)
      || allCards.find(c => c.type === paste.type);
    if (!target) return;
    byId('connector-search').value = '';
    searchQuery = '';
    detectedPaste = null;
    if (byId('paste-detect-card')) byId('paste-detect-card').hidden = true;
    void selectConnector(target, paste);
  };

  const handleQuickPasteText = rawText => {
    const qpIn = byId('quick-paste-input');
    const qpSt = byId('quick-paste-status');
    const text = String(rawText ?? qpIn?.value ?? '').trim();
    if (!text) return;
    const parsed = parseConnectionString(text, selectedCard?.type || '');
    if (parsed.matched) {
      if (qpIn) qpIn.value = '';
      applyParsedConnection(parsed);
      if (qpSt) {
        qpSt.textContent = `Applied ${parsed.label}: ${parsed.summary}.`;
        qpSt.className = 'gw-field__hint grai-autofill-hint';
        qpSt.hidden = false;
      }
    } else if (qpSt) {
      const example = connectionUrlPlaceholder(selectedCard?.type || '', currentSpec?.schema, selectedCard?.variant);
      qpSt.textContent = example && example.includes('://')
        ? `Not a recognized connection URL (for example: ${example}).`
        : 'Not a recognized connection URL (supports postgres://, mysql://, mongodb+srv://, redis://, clickhouse://, sqlserver://, oracle://, neo4j+s://, ssh://, jdbc:, and https://).';
      qpSt.className = 'gw-field__error';
      qpSt.hidden = false;
    }
  };

  const onQuickPasteApply = () => handleQuickPasteText();
  const onQuickPasteKeyDown = ev => {
    if (ev?.key === 'Enter') {
      ev.preventDefault?.();
      handleQuickPasteText();
    }
  };
  const onQuickPasteEvent = ev => {
    const pasted = ev?.clipboardData?.getData?.('text') || '';
    if (pasted && parseConnectionString(pasted, selectedCard?.type || '').matched) {
      ev.preventDefault?.();
      handleQuickPasteText(pasted);
    }
  };

  const onNameInput = () => {
    nameTouched = true;
    const hintEl = byId('conn-name-hint');
    if (hintEl) {
      hintEl.textContent = 'Lowercase letters, digits, and dashes.';
      hintEl.className = 'gw-field__hint';
    }
    setNameError(validateConnectionName(byId('conn-name').value));
  };

  const onBack = () => {
    clearSelection();
    selectedCard = null;
    byId('picker-step').hidden = false;
    byId('config-step').hidden = true;
    byId('form-footer').hidden = true;
    showError('');
    showSuccess('');
    renderPicker();
  };

  const onEnvChange = () => {
    if (!selectedCard || !currentSpec) return;
    const env = byId('conn-env').value || 'dev';
    applyEnvDefaultsToMap(currentSpec.schema, fieldValues, env, dirtyFields);
    compiledFields = compileSchemaFields(currentSpec.schema, env, currentSpec.secretFields, fieldValues);
    for (const f of compiledFields) {
      if (f.secret || fieldValues.has(f.pointer)) continue;
      if (f.defaultValue !== undefined) fieldValues.set(f.pointer, f.defaultValue);
    }
    renderCompiledFieldSections();
    for (const p of activePickers) p.picker.sync?.();
    suggestionCtrl?.schedule('both');
  };

  const onTest = () => void submit('test');
  const onSave = () => void submit('save');
  const onTrustHostKey = () => {
    if (!pendingConfirmation) return;
    if (!isRecord(pendingConfirmation.configPatch)) {
      if (transport.mode !== 'loopback') void openFormInGrai('GRAI opened this form in your browser. Test and save the connection there.');
      return;
    }
    const patch = pendingConfirmation.configPatch;
    const retryFn = pendingTrustRetry;
    configPatchOverlay = deepMergeConfig(configPatchOverlay, patch);
    applyConfigPatchToValuesMap(fieldValues, patch);
    pendingConfirmation = null;
    pendingTrustRetry = null;
    if (byId('host-key-confirm-box')) byId('host-key-confirm-box').hidden = true;
    renderCompiledFieldSections();
    if (typeof retryFn === 'function') retryFn();
    else void submit('test');
  };

  byId('connector-search').addEventListener('input', onSearch);
  byId('connector-search').addEventListener('paste', onSearchPaste);
  byId('paste-detect-use-btn')?.addEventListener('click', onUseDetectedPaste);
  byId('quick-paste-apply-btn')?.addEventListener('click', onQuickPasteApply);
  byId('quick-paste-input')?.addEventListener('keydown', onQuickPasteKeyDown);
  byId('quick-paste-input')?.addEventListener('paste', onQuickPasteEvent);
  byId('conn-name')?.addEventListener('input', onNameInput);
  byId('change-connector-button').addEventListener('click', onBack);
  byId('package-retry').addEventListener('click', retryPackage);
  byId('back-button').addEventListener('click', onBack);
  byId('conn-env').addEventListener('change', onEnvChange);
  byId('test-connection-button').addEventListener('click', onTest);
  byId('save-connection-button').addEventListener('click', onSave);
  byId('trust-host-key-button')?.addEventListener('click', onTrustHostKey);

  renderPicker();
  updateSecurityBadge();

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    clearSelection();
    transport.destroy();
    byId('connector-search').removeEventListener('input', onSearch);
    byId('connector-search').removeEventListener('paste', onSearchPaste);
    byId('paste-detect-use-btn')?.removeEventListener('click', onUseDetectedPaste);
    byId('quick-paste-apply-btn')?.removeEventListener('click', onQuickPasteApply);
    byId('quick-paste-input')?.removeEventListener('keydown', onQuickPasteKeyDown);
    byId('quick-paste-input')?.removeEventListener('paste', onQuickPasteEvent);
    byId('conn-name')?.removeEventListener('input', onNameInput);
    byId('change-connector-button').removeEventListener('click', onBack);
    byId('package-retry').removeEventListener('click', retryPackage);
    byId('back-button').removeEventListener('click', onBack);
    byId('conn-env').removeEventListener('change', onEnvChange);
    byId('test-connection-button').removeEventListener('click', onTest);
    byId('save-connection-button').removeEventListener('click', onSave);
    byId('trust-host-key-button')?.removeEventListener('click', onTrustHostKey);
  }

  return { destroy, transport, selectConnector };
}

if (typeof window !== 'undefined' && window.document?.getElementById?.('connection-form')) {
  mountConnectionForm(window);
}
