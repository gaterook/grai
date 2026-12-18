module github.com/gaterook/grai/workers/cassandra

go 1.27.5

require (
	github.com/apache/cassandra-gocql-driver/v2 v2.2.0
	github.com/gaterook/grai v0.0.0
	gopkg.in/inf.v0 v0.9.1
)

require (
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/gaterook/grai => ../..
