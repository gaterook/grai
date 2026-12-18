module github.com/gaterook/grai/workers/http

go 1.27.5

replace github.com/gaterook/grai => ../..

require (
	github.com/aws/aws-sdk-go-v2 v1.51.1
	github.com/gaterook/grai v0.0.0
	github.com/vektah/gqlparser/v2 v2.5.67
	go.yaml.in/yaml/v3 v3.0.6
)

require (
	github.com/aws/smithy-go v1.31.2 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)
