module github.com/gaterook/grai/workers/ssh

go 1.27.5

replace github.com/gaterook/grai => ../..

require (
	github.com/gaterook/grai v0.0.0
	github.com/pkg/sftp v1.13.13
	golang.org/x/crypto v0.62.0
)

require (
	github.com/kr/fs v0.1.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)
