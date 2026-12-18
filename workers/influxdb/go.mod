module github.com/gaterook/grai/workers/influxdb

go 1.27.5

replace github.com/gaterook/grai => ../..

require (
	github.com/gaterook/grai v0.0.0
	github.com/influxdata/influxql v1.4.1
	github.com/influxdata/line-protocol/v2 v2.2.1
)

require (
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	google.golang.org/protobuf v1.33.0 // indirect
)
