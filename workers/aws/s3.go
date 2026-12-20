package aws

import (
	"bytes"

	"cmp"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

func init() {
	p := provider{"s3", []string{"s3_list_buckets", "s3_get_bucket", "s3_list_objects", "s3_list_object_versions", "s3_head_object", "s3_get_object_tags", "s3_read_object", "s3_put_object", "s3_put_object_tags", "s3_copy_object", "s3_delete_object", "s3_delete_objects"}, openS3}
	factories[p.kind] = func() worker.Driver {
		d := p.driver()
		d.Masked = true
		suggest := d.Suggest
		d.Suggest = func(ctx context.Context, session worker.Session, x gpp.SuggestParams) gpp.Suggestions {
			var m obj
			_ = decode(x.Connection.Config, &m)
			if x.Scope != gpp.SuggestScopeService && get(m, "endpoint") != "" {
				return s3Provider(get(m, "endpoint"))
			}
			if m != nil && x.Scope == gpp.SuggestScopeService && get(m, "region") == "" && get(m, "endpoint") == "" {
				m["region"] = "us-east-1"
				x.Connection.Config = raw(m)
			}
			return suggest(ctx, session, x)
		}
		return d
	}
}

const s3Cursor = "s31."

var (
	s3Bucket    = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{1,220}[A-Za-z0-9]$")
	s3AWSBucket = regexp.MustCompile("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
	s3Label     = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
	s3Glob      = regexp.MustCompile("^([A-Za-z0-9._*-]{1,222})(?:@([0-9]{12}|any))?$")
	s3Version   = regexp.MustCompile("^[A-Za-z0-9._+/=-]+$")
	s3Prefix    = regexp.MustCompile("^[A-Za-z0-9._-]{0,222}$")
	s3Account   = regexp.MustCompile("^[0-9]{12}$")
	s3Hidden    = regexp.MustCompile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\u00ad\u061c]")
)

type s3 struct {
	awsauth.Client
	base                                *url.URL
	custom, pathStyle                   bool
	region, bucket, key, version, owner string
	buckets, entries                    []string // names or patterns, and the entries as written
	owners                              []string // the account written after "@" in entries[i], "any" or ""
	accountKey                          string
}

func openS3(r *request) (backend, error) {
	config := r.config
	creds := object(config["credentials"])
	endpoint := get(config, "endpoint")
	s := &s3{custom: endpoint != "", region: r.region, buckets: texts(config["buckets"])}
	s.Label = r.cfg.Name
	s.NoPolicy = creds["sessionPolicy"] == "none"
	s.pathStyle = s.custom
	if v, ok := config["pathStyle"].(bool); ok {
		s.pathStyle = v
	}
	if config["buckets"] != nil && (array(config["buckets"]) == nil || len(s.buckets) != len(array(config["buckets"]))) {
		return nil, invalid
	}
	s.entries = slices.Clone(s.buckets)
	for i, g := range s.entries {
		parts := s3Glob.FindStringSubmatch(g)
		// "@any" accepts whoever owns one exact bucket, such as a public dataset; never a pattern.
		// Other storage has no AWS accounts.
		if parts == nil || s.custom && parts[2] != "" || parts[2] == "any" && strings.Contains(parts[1], "*") || slices.Contains(s.buckets[:i], parts[1]) {
			return nil, invalid
		}
		s.buckets[i] = parts[1]
		s.owners = append(s.owners, parts[2])
	}
	// Two patterns that match one name would leave its owner to their order.
	for i, a := range s.buckets {
		for j, b := range s.buckets[:i] {
			if s.owners[i] != s.owners[j] && s3Overlap(a, b) {
				return nil, invalid
			}
		}
	}
	var e error
	if s.custom {
		s.Spec, e = awsauth.CompatibleS3(raw(creds), "/credentials", r.region)
		if e != nil {
			return nil, e
		}
		u, e := url.Parse(endpoint)
		if e != nil || !slices.Contains([]string{"http", "https"}, u.Scheme) || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(endpoint, "#") || strings.Contains(u.Path, "\\") || s3Dot(u.Path) {
			return nil, invalid
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if strings.HasSuffix(host, ".amazonaws.com") || strings.HasSuffix(host, ".amazonaws.com.cn") || host == "amazonaws.com" {
			return nil, denied
		}
		if u.Port() != "" {
			if n, e := strconv.Atoi(u.Port()); e != nil || n <= 0 || n > 65535 {
				return nil, invalid
			}
		}
		s.base = u
	} else {
		s.Spec, e = awsauth.Parse(raw(creds), "/credentials", r.region)
		if e != nil {
			return nil, e
		}
		s.base = &url.URL{Scheme: "https", Host: s.Spec.Endpoint("s3")}
	}
	s.accountKey = strings.Join([]string{r.cfg.ID, strconv.FormatInt(r.cfg.Version, 10), s.Spec.Source, s.Spec.AccessKeyID, s.Spec.Profile}, "|")
	return s, nil
}
func s3Dot(key string) bool {
	for _, part := range strings.Split(key, "/") {
		name, _, _ := strings.Cut(part, ";")
		if name == "." || name == ".." {
			return true
		}
	}
	return false
}
func validKey(key string, write bool) bool {
	return key != "" && len(key) <= 1024 && utf8.ValidString(key) && strings.IndexFunc(key, unicode.IsControl) < 0 && !strings.Contains(key, "\\") && !s3Dot(key) && (!write || !s3Hidden.MatchString(key))
}

// s3Overlap reports whether two bucket patterns match a common name. With "*" as the only
// wildcard, two patterns that both hold one do exactly when their literal prefixes agree and
// their literal suffixes agree.
func s3Overlap(a, b string) bool {
	if !strings.Contains(a, "*") || !strings.Contains(b, "*") {
		return false // an exact name decides before any pattern
	}
	ap, as := a[:strings.IndexByte(a, '*')], a[strings.LastIndexByte(a, '*')+1:]
	bp, bs := b[:strings.IndexByte(b, '*')], b[strings.LastIndexByte(b, '*')+1:]
	return (strings.HasPrefix(ap, bp) || strings.HasPrefix(bp, ap)) && (strings.HasSuffix(as, bs) || strings.HasSuffix(bs, as))
}

// ownerOf returns the owner written for bucket: that of its exact entry, else that of the
// matching pattern with the longest literal prefix. "" means the credentials' own account.
func (s *s3) ownerOf(bucket string) string {
	owner, best := "", -1
	for i, g := range s.buckets {
		if g == bucket {
			return s.owners[i]
		}
		if ok, _ := path.Match(g, bucket); ok && strings.IndexByte(g, '*') > best {
			owner, best = s.owners[i], strings.IndexByte(g, '*')
		}
	}
	return owner
}

const s3AccountTTL = time.Hour

// s3Accounts keeps the credentials' own account per connection version and credentials for an
// hour, as the reference connector does, so each call does not ask STS again.
var s3Accounts = struct {
	sync.Mutex
	m map[string]s3Known
}{m: map[string]s3Known{}}

type s3Known struct {
	account string
	at      time.Time
}

// ownAccount returns the account of an assumed role, else the one kept for these credentials,
// else what lookup finds.
func (s *s3) ownAccount(lookup func() (string, error)) (string, error) {
	if s.Spec.RoleARN != "" {
		return strings.Split(s.Spec.RoleARN, ":")[4], nil
	}
	s3Accounts.Lock()
	known, ok := s3Accounts.m[s.accountKey]
	s3Accounts.Unlock()
	if ok && time.Since(known.at) < s3AccountTTL {
		return known.account, nil
	}
	account, e := lookup()
	if e == nil {
		s.remember(account)
	}
	return account, e
}
func (s *s3) remember(account string) {
	if s.custom || s.Spec.RoleARN != "" || !s3Account.MatchString(account) {
		return
	}
	s3Accounts.Lock()
	defer s3Accounts.Unlock()
	if len(s3Accounts.m) > 1000 {
		clear(s3Accounts.m)
	}
	s3Accounts.m[s.accountKey] = s3Known{account, time.Now()}
}
func (s *s3) allowed(bucket string) bool {
	valid := s3Bucket.MatchString(bucket)
	if !s.custom {
		valid = s3AWSBucket.MatchString(bucket) && !strings.HasSuffix(bucket, "--x-s3")
	}
	return valid && !strings.Contains(bucket, "..") && allows(s.buckets, bucket)
}
func (s *s3) plan(r *request) (action, error) {
	m := r.args
	s.bucket = str(m["bucket"])
	s.key = str(m["key"])
	s.version = str(m["versionId"])
	if r.tool != "s3_list_buckets" && !s.allowed(s.bucket) {
		return action{}, worker.PublicError("Choose an allowed bucket for this connection.")
	}
	if len(s.version) > 1024 || s.version != "" && !s3Version.MatchString(s.version) {
		return action{}, invalid
	}
	a := action{preview: gpp.ActionPreview{Target: r.cfg.Name + " · " + s.base.Host, Kind: "JSON", Language: "json", Text: string(raw(m)), Summary: r.tool + " on " + r.cfg.Name, AuditFacets: map[string]string{"tool": r.tool}}}
	switch r.tool {
	case "s3_list_buckets":
		if !s3Prefix.MatchString(str(m["prefix"])) {
			return action{}, invalid
		}
		a.run = func() (gpp.ToolResult, error) { return s.listBuckets(r) }
	case "s3_get_bucket":
		sections, e := s3Sections(m)
		if e != nil {
			return action{}, e
		}
		a.run = func() (gpp.ToolResult, error) { return s.settings(r, sections) }
	case "s3_list_objects", "s3_list_object_versions":
		for _, k := range []string{"prefix", "delimiter", "startAfter"} {
			if v := str(m[k]); len(v) > 1024 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
				return action{}, invalid
			}
		}
		a.run = func() (gpp.ToolResult, error) { return s.list(r, r.tool == "s3_list_object_versions") }
	case "s3_head_object", "s3_get_object_tags", "s3_read_object":
		if !validKey(s.key, false) {
			return action{}, invalid
		}
		switch r.tool {
		case "s3_head_object":
			a.run = func() (gpp.ToolResult, error) { return s.headObject(r) }
		case "s3_get_object_tags":
			a.run = func() (gpp.ToolResult, error) { return s.tags(r) }
		default:
			if s3Sensitive.MatchString(s.key) || !slices.Contains([]string{"", "base64", "text"}, str(m["format"])) {
				return action{}, denied
			}
			a.run = func() (gpp.ToolResult, error) { return s.readObject(r) }
		}
	default:
		return s.change(r, a)
	}
	return a, nil
}

type s3Request struct {
	method, bucket, key string
	params              url.Values
	headers             http.Header
	body                []byte
}

func s3Op(method, bucket, key, version string) s3Request {
	q := s3Request{method: method, bucket: bucket, key: key, params: url.Values{}, headers: http.Header{}}
	if version != "" {
		q.params.Set("versionId", version)
	}
	return q
}
func s3Escape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
func s3Path(key string) string { return strings.ReplaceAll(s3Escape(key), "%2F", "/") }
func (s *s3) uri(q s3Request) string {
	host, path := s.base.Host, strings.TrimRight(s.base.EscapedPath(), "/")
	if q.bucket == "" {
		path += "/"
	} else {
		if !s.pathStyle && s3Label.MatchString(q.bucket) && net.ParseIP(s.base.Hostname()) == nil {
			host = q.bucket + "." + host
			if q.key == "" {
				path += "/"
			}
		} else {
			path += "/" + q.bucket
		}
		if q.key != "" {
			path += "/" + s3Path(q.key)
		}
	}
	if len(q.params) > 0 {
		path += "?" + strings.ReplaceAll(q.params.Encode(), "+", "%20")
	}
	return s.base.Scheme + "://" + host + path
}

type s3Response struct {
	status  int
	headers http.Header
	data    []byte
	cut     bool
}

func (a s3Response) err() error {
	switch a.status {
	case 200, 201, 204, 206:
		return nil
	case 301, 307:
		return worker.PublicError("Check the bucket region. S3 redirects are disabled.")
	case 403:
		return worker.PublicError("S3 denied access. Verify the credentials, permissions and bucket owner: a bucket of another account is listed as name@account.")
	case 404:
		return worker.PublicError("The requested S3 bucket, object or version was not found.")
	case 412:
		return worker.PublicError("An S3 precondition failed. Check the current version and ETag.")
	}
	return worker.PublicError(fmt.Sprintf("S3 returned HTTP %d.", a.status))
}
func (s *s3) send(r *request, q s3Request, policy string, maxBytes int) (s3Response, error) {
	var zero s3Response
	ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
	defer cancel()
	keys, e := s.Credentials(ctx, r.s, policy)
	if e != nil {
		return zero, e
	}
	req, e := http.NewRequestWithContext(ctx, q.method, s.uri(q), bytes.NewReader(q.body))
	if e != nil {
		return zero, invalid
	}
	req.Header = q.headers.Clone()
	req.Header.Set("Accept-Encoding", "identity")
	// A bucket name is global: whoever holds a name that a pattern or a stale entry matches
	// would receive reads and writes. S3 refuses requests to a bucket another account owns.
	if !s.custom && q.bucket != "" {
		source, _, _ := strings.Cut(q.headers.Get("X-Amz-Copy-Source"), "/")
		owner, sourceOwner := s.ownerOf(q.bucket), ""
		if source != "" {
			sourceOwner = s.ownerOf(source)
		}
		if s.owner == "" && (owner == "" || source != "" && sourceOwner == "") {
			s.owner, e = s.ownAccount(func() (string, error) {
				_, account, e := s.Spec.CallerIdentity(ctx, r.s, keys)
				return account, e
			})
			if e != nil {
				return zero, e
			}
		}
		owner, sourceOwner = cmp.Or(owner, s.owner), cmp.Or(sourceOwner, s.owner)
		if owner != "any" && !s3Account.MatchString(owner) || source != "" && sourceOwner != "any" && !s3Account.MatchString(sourceOwner) {
			return zero, denied
		}
		if owner != "any" {
			req.Header.Set("X-Amz-Expected-Bucket-Owner", owner)
		}
		if source != "" && sourceOwner != "any" {
			req.Header.Set("X-Amz-Source-Expected-Bucket-Owner", sourceOwner)
		}
	}
	if e = s.Spec.SignWith(ctx, r.s, keys, req, q.body, "s3"); e != nil {
		return zero, e
	}
	mutation := q.method != "HEAD" && q.method != "GET"
	uncertain := malformed
	if mutation {
		uncertain = awsauth.Unknown
	}
	resp, e := r.s.Do(req)
	if e != nil {
		return zero, uncertain
	}
	defer resp.Body.Close()
	if mutation && resp.StatusCode >= 500 {
		return zero, uncertain
	}
	if resp.StatusCode >= 300 {
		maxBytes = 65536
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if e != nil {
		return zero, uncertain
	}
	return s3Response{resp.StatusCode, resp.Header, data[:min(maxBytes, len(data))], len(data) > maxBytes}, nil
}

// Decode only a bounded XML tree and reject directives, including doctypes.
type s3Node struct {
	name, text string
	children   []*s3Node
}

func (a s3Response) tree() (*s3Node, error) {
	if a.cut {
		return nil, malformed
	}
	root := &s3Node{}
	stack := []*s3Node{root}
	d := xml.NewDecoder(bytes.NewReader(a.data))
	n := 0
	for {
		tok, e := d.Token()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, malformed
		}
		cur := stack[len(stack)-1]
		switch x := tok.(type) {
		case xml.Directive:
			return nil, malformed
		case xml.StartElement:
			n++
			if len(stack) > 32 || n > 150000 {
				return nil, malformed
			}
			child := &s3Node{name: x.Name.Local}
			cur.children = append(cur.children, child)
			stack = append(stack, child)
		case xml.EndElement:
			if len(stack) < 2 {
				return nil, malformed
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(cur.text)+len(x) > 1<<20 {
				return nil, malformed
			}
			cur.text += string(x)
		}
	}
	if len(stack) != 1 || len(root.children) != 1 {
		return nil, malformed
	}
	return root.children[0], nil
}
func (n *s3Node) child(name string) *s3Node {
	for _, x := range n.children {
		if x.name == name {
			return x
		}
	}
	return &s3Node{}
}
func (n *s3Node) get(name string) string { return n.child(name).text }
func put(m obj, k, v string) {
	if v != "" {
		m[k] = v
	}
}
func (s *s3) arn(b string) string { return "arn:" + awsauth.Partition(s.region) + ":s3:::" + b }
func (s *s3) kms(write bool) obj {
	actions := []string{"kms:Decrypt"}
	if write {
		actions = append(actions, "kms:GenerateDataKey")
	}
	return obj{"Effect": "Allow", "Action": actions, "Resource": []string{"*"}, "Condition": obj{"StringEquals": obj{"kms:ViaService": []string{s.Spec.Endpoint("s3")}}}}
}
func s3Policy(stmts ...any) string {
	return string(raw(obj{"Version": "2012-10-17", "Statement": stmts}))
}
func (s *s3) readPolicy(bucket string) string {
	arn := s.arn(bucket)
	return s3Policy(awsauth.Allow("s3:GetObject s3:GetObjectVersion", arn+"/*"), awsauth.Allow("s3:ListBucket", arn), s.kms(false))
}
func s3Budget(r *request) int { return max(4096, int(r.limits.MaxResponseBytes*3/4)-2048) }
