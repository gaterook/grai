module github.com/gaterook/grai/workers/neo4j

go 1.27.5

require (
	github.com/gaterook/grai v0.0.0
	github.com/neo4j/neo4j-go-driver/v6 v6.4.0
	golang.org/x/text v0.45.0
)

require (
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/gaterook/grai => ../..
