module github.com/gaterook/grai/workers/redis

go 1.27.5

require (
	github.com/gaterook/grai v0.0.0
	github.com/redis/go-redis/v9 v9.24.1
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/gaterook/grai => ../..
