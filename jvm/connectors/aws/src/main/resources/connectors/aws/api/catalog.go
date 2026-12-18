// Package catalog exposes the pinned, offline AWS protocol models to native
// workers. Each service remains compressed until that service is requested.
package catalog

import "embed"

//go:embed index.json services/*.json.gz
var Files embed.FS
