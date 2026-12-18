package httpconn

var forbiddenHeaders = []string{"host", "content-length", "transfer-encoding", "connection",
	"keep-alive", "upgrade", "te", "trailer", "cookie", "cookie2", "authorization", "forwarded", "x-real-ip",
	"accept-encoding", "content-encoding", "content-type", "expect", "user-agent", "via", "max-forwards",
	"x-http-method-override", "x-http-method", "x-method-override", "x-original-url", "x-rewrite-url",
	"x-override-url", "x-host", "x-forwarded", "x-client-ip", "true-client-ip", "cf-connecting-ip",
	"fastly-client-ip", "x-cluster-client-ip", "x-originating-ip", "x-remote-ip", "x-remote-addr", "client-ip"}
var visibleHeaders = []string{"content-type", "content-length", "location", "etag",
	"last-modified", "cache-control", "retry-after", "link", "allow", "www-authenticate", "x-request-id",
	"x-correlation-id", "content-language", "content-range", "accept-ranges", "date"}
