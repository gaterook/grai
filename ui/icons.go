package ui

import (
	"embed"
	"encoding/base64"
	"path/filepath"
	"strings"
	"sync"
)

// IntegrationsFS holds embedded vendor connector icons (SVGs and PNGs) from GateRook.
//
//go:embed assets/integrations/*.svg assets/integrations/*.png
var IntegrationsFS embed.FS

// typeIconFiles maps all 53 GRAI connector types (plus common aliases) to their
// embedded asset filename inside ui/assets/integrations/.
var typeIconFiles = map[string]string{
	// SQL & Relational
	"postgres":   "postgresql.svg",
	"postgresql": "postgresql.svg",
	"mysql":      "mysql.svg",
	"sqlite":     "sqlite.svg",
	"oracle":     "oracle.svg",
	"sqlserver":  "sqlserver.svg",
	"mssql":      "sqlserver.svg",
	"clickhouse": "clickhouse.svg",
	"duckdb":     "duckdb.svg",
	"h2":         "database.svg",
	"msaccess":   "database.svg",

	// Cloud Data Warehouses
	"athena":     "athena.svg",
	"bigquery":   "bigquery.svg",
	"databricks": "databricks.svg",
	"redshift":   "redshift.svg",
	"snowflake":  "snowflake.svg",
	"spanner":    "spanner.svg",
	"trino":      "trino.svg",

	// NoSQL, Graph, Time-Series, Key-Value
	"mongodb":       "mongodb.svg",
	"mongo":         "mongodb.svg",
	"redis":         "redis.svg",
	"cassandra":     "cassandra.svg",
	"neo4j":         "neo4j.svg",
	"cosmosdb":      "cosmosdb.svg",
	"dynamodb":      "dynamodb.svg",
	"firestore":     "firestore.svg",
	"firebase-rtdb": "firebase-realtime-database.svg",
	"influxdb":      "influxdb.svg",

	// Metrics & Alerting
	"prometheus":   "prometheus.svg",
	"alertmanager": "prometheus.svg",

	// Search & Vector
	"opensearch":      "opensearch.svg",
	"elasticsearch":   "elasticsearch.svg",
	"pinecone":        "pinecone.svg",
	"qdrant":          "qdrant.svg",
	"milvus":          "milvus.svg",
	"weaviate":        "weaviate.svg",
	"chroma":          "chroma.svg",
	"algolia":         "algolia.svg",
	"meilisearch":     "meilisearch.svg",
	"typesense":       "typesense.png",
	"azure-ai-search": "azure-ai-search.svg",

	// Cloud & Storage
	"aws":        "aws.svg",
	"gcp":        "google-cloud.png",
	"azure":      "azure.svg",
	"cloudflare": "cloudflare.png",
	"s3":         "s3.svg",

	// Kubernetes
	"kubernetes": "kubernetes.svg",
	"k8s":        "kubernetes.svg",

	// Logs
	"logs":          "logs.svg",
	"gcp-logging":   "cloud-logging.svg",
	"loki":          "loki.svg",
	"cloudwatch":    "cloudwatch.svg",
	"azure-monitor": "azure-monitor.svg",
	"ssh-logs":      "logs.svg",

	// Remote Access, HTTP & MCP
	"ssh":        "ssh.svg",
	"http":       "http.svg",
	"mcp-server": "mcp.svg",
}

// compatibleMarkByKey maps "<baseType>:<variant>" compatible service keys to their
// specific vendor mark file when the variant ID differs from the filename.
var compatibleMarkByKey = map[string]string{
	"postgres:supabase":        "supabase.svg",
	"postgres:neon":            "neon.svg",
	"postgres:aws-rds":         "aws-rds.svg",
	"postgres:cloud-sql":       "gcp-cloud-sql.svg",
	"postgres:alloydb":         "gcp-alloydb.svg",
	"postgres:azure":           "azure-postgresql.svg",
	"postgres:timescale":       "timescale.svg",
	"postgres:postgis":         "postgis.svg",
	"postgres:cockroachdb":     "cockroachdb.svg",
	"postgres:yugabytedb":      "yugabytedb.svg",
	"postgres:edb":             "edb.png",
	"postgres:greenplum":       "greenplum.png",
	"mysql:mariadb":            "mariadb.svg",
	"mysql:aws-rds":            "aws-rds.svg",
	"mysql:cloud-sql":          "gcp-cloud-sql.svg",
	"mysql:azure":              "azure-mysql.svg",
	"mysql:planetscale":        "planetscale.svg",
	"mysql:vitess":             "vitess.svg",
	"mysql:tidb":               "tidb.svg",
	"mysql:singlestore":        "singlestore.png",
	"mysql:percona":            "percona.svg",
	"mysql:oceanbase":          "oceanbase.svg",
	"mysql:polardb":            "polardb.png",
	"mysql:starrocks":          "starrocks.svg",
	"mysql:doris":              "doris.svg",
	"sqlserver:azure-sql":      "azure-sql.svg",
	"sqlserver:azure-sql-mi":   "azure-sql-mi.svg",
	"sqlserver:aws-rds":        "aws-rds.svg",
	"oracle:aws-rds":           "aws-rds.svg",
	"oracle:autonomous":        "oracle.svg",
	"mongodb:atlas":            "mongodb.svg",
	"mongodb:documentdb":       "aws-documentdb.svg",
	"mongodb:cosmosdb":         "cosmosdb.svg",
	"mongodb:percona":          "percona.svg",
	"mongodb:firestore":        "firestore.svg",
	"redis:valkey":             "valkey.svg",
	"redis:elasticache":        "aws-elasticache.svg",
	"redis:memorystore":        "gcp-memorystore.svg",
	"redis:azure":              "azure-cache-redis.svg",
	"redis:upstash":            "upstash.svg",
	"redis:dragonfly":          "dragonfly.svg",
	"redis:garnet":             "garnet.png",
	"cassandra:scylladb":       "scylladb.svg",
	"cassandra:keyspaces":      "aws-keyspaces.svg",
	"cassandra:azure":          "azure-cassandra.svg",
	"prometheus:thanos":        "thanos.svg",
	"prometheus:mimir":         "mimir.svg",
	"prometheus:cortex":        "cortex.svg",
	"prometheus:victoriametrics": "victoriametrics.png",
	"prometheus:grafana-cloud": "grafana.svg",
	"trino:starburst":          "starburst.svg",
	"databricks:azure":         "azure-databricks.svg",
	"opensearch:aws":           "aws-opensearch.svg",
	"elasticsearch:cloud":      "elasticsearch.svg",
	"neo4j:aura":               "neo4j.svg",
	"influxdb:cloud":           "influxdb.svg",
	"milvus:zilliz":            "zilliz.png",
	"qdrant:cloud":             "qdrant.svg",
	"weaviate:cloud":           "weaviate.svg",
	"chroma:cloud":             "chroma.svg",
	"meilisearch:cloud":        "meilisearch.svg",
	"typesense:cloud":          "typesense.png",
	"loki:grafana-cloud":       "grafana.svg",
	"kubernetes:eks":           "aws-eks.svg",
	"kubernetes:gke":           "gcp-gke.svg",
	"kubernetes:aks":           "azure-aks.svg",
	"kubernetes:k3s":           "k3s.svg",
}

var iconDataURICache sync.Map // map[string]string (filename -> data URI)

func mimeForFilename(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	default:
		return ""
	}
}

// IntegrationAsset loads one embedded integration icon by bare filename.
// Rejects path traversal, directory separators, and unsupported extensions.
func IntegrationAsset(name string) (mime string, data []byte, ok bool) {
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") || filepath.Base(name) != name {
		return "", nil, false
	}
	if name == "logo-mark.svg" {
		b, err := AssetsFS.ReadFile("assets/logo-mark.svg")
		if err != nil {
			return "", nil, false
		}
		return "image/svg+xml", b, true
	}
	mime = mimeForFilename(name)
	if mime == "" {
		return "", nil, false
	}
	b, err := IntegrationsFS.ReadFile("assets/integrations/" + name)
	if err != nil {
		return "", nil, false
	}
	return mime, b, true
}

func resolveIntegrationFile(candidate string) (filename, mime string, data []byte, ok bool) {
	c := strings.ToLower(strings.TrimSpace(candidate))
	if c == "" {
		return "", "", nil, false
	}
	// Try exact filename first if it already carries an extension.
	if strings.Contains(c, ".") {
		if m, d, found := IntegrationAsset(c); found {
			return c, m, d, true
		}
		return "", "", nil, false
	}
	for _, ext := range []string{".svg", ".png"} {
		fn := c + ext
		if m, d, found := IntegrationAsset(fn); found {
			return fn, m, d, true
		}
	}
	return "", "", nil, false
}

// IconForType resolves a connector type ID and optional compatible service mark/variant
// to an embedded vendor SVG or PNG asset, falling back cleanly to GRAI's logo-mark.svg.
func IconForType(typeID, mark string) (filename string, mime string, data []byte, ok bool) {
	t := strings.ToLower(strings.TrimSpace(typeID))
	m := strings.ToLower(strings.TrimSpace(mark))

	// Support composite card key in typeID (e.g. "postgres:supabase").
	if m == "" && strings.Contains(t, ":") {
		parts := strings.SplitN(t, ":", 2)
		t = strings.TrimSpace(parts[0])
		m = strings.TrimSpace(parts[1])
	}

	// 1. Explicit compatible-service mark or variant lookup.
	if m != "" {
		if t != "" {
			if mapped, exists := compatibleMarkByKey[t+":"+m]; exists {
				if fn, mt, d, found := resolveIntegrationFile(mapped); found {
					return fn, mt, d, true
				}
			}
		}
		if fn, mt, d, found := resolveIntegrationFile(m); found {
			return fn, mt, d, true
		}
		if mapped, exists := typeIconFiles[m]; exists {
			if fn, mt, d, found := resolveIntegrationFile(mapped); found {
				return fn, mt, d, true
			}
		}
	}

	// 2. Base connector type lookup.
	if t != "" {
		if mapped, exists := typeIconFiles[t]; exists {
			if fn, mt, d, found := resolveIntegrationFile(mapped); found {
				return fn, mt, d, true
			}
		}
		if fn, mt, d, found := resolveIntegrationFile(t); found {
			return fn, mt, d, true
		}
	}

	// 3. Clean fallback to GateRook/GRAI logo mark.
	if mt, d, found := IntegrationAsset("logo-mark.svg"); found {
		return "logo-mark.svg", mt, d, true
	}
	return "", "", nil, false
}

// IconURL returns the loopback static asset URL path for a connector type and optional mark.
func IconURL(typeID, mark string) string {
	fn, _, _, ok := IconForType(typeID, mark)
	if !ok || fn == "" {
		return ""
	}
	return "/assets/integrations/" + fn
}

// IconDataURI returns a cached base64 data: URI suitable for CSP-strict MCP App iframes.
func IconDataURI(typeID, mark string) string {
	fn, mime, data, ok := IconForType(typeID, mark)
	if !ok || fn == "" || len(data) == 0 {
		return ""
	}
	if cached, found := iconDataURICache.Load(fn); found {
		return cached.(string)
	}
	uri := "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(data)
	iconDataURICache.Store(fn, uri)
	return uri
}

// IconDataURIMap returns a map of filename -> data URI for icons up to maxBytes (0 = all).
func IconDataURIMap(filenames []string, maxBytes int) map[string]string {
	out := make(map[string]string, len(filenames))
	for _, fn := range filenames {
		if fn == "" {
			continue
		}
		if _, dup := out[fn]; dup {
			continue
		}
		mime, data, ok := IntegrationAsset(fn)
		if !ok || len(data) == 0 {
			continue
		}
		if maxBytes > 0 && len(data) > maxBytes {
			continue
		}
		if cached, found := iconDataURICache.Load(fn); found {
			out[fn] = cached.(string)
			continue
		}
		uri := "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(data)
		iconDataURICache.Store(fn, uri)
		out[fn] = uri
	}
	return out
}
