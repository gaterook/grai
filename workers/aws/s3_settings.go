package aws

import (
	"cmp"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

type s3Section struct{ name, query, operation, root string }

var s3All = []s3Section{
	{"location", "location", "GetBucketLocation", "LocationConstraint"},
	{"versioning", "versioning", "GetBucketVersioning", "VersioningConfiguration"},
	{"encryption", "encryption", "GetEncryptionConfiguration", "ServerSideEncryptionConfiguration"},
	{"lifecycle", "lifecycle", "GetLifecycleConfiguration", "LifecycleConfiguration"},
	{"cors", "cors", "GetBucketCORS", "CORSConfiguration"},
	{"objectLock", "object-lock", "GetBucketObjectLockConfiguration", "ObjectLockConfiguration"},
	{"publicAccessBlock", "publicAccessBlock", "GetBucketPublicAccessBlock", "PublicAccessBlockConfiguration"},
}

func s3Sections(a obj) ([]s3Section, error) {
	if a["sections"] == nil {
		return s3All, nil
	}
	names := texts(a["sections"])
	if len(names) == 0 {
		return nil, invalid
	}
	var sections []s3Section
	for _, s := range s3All {
		if slices.Contains(names, s.name) {
			sections = append(sections, s)
		}
	}
	if len(sections) != len(names) {
		return nil, invalid
	}
	return sections, nil
}
func (s *s3) settings(r *request, sections []s3Section) (gpp.ToolResult, error) {
	out := obj{"bucket": s.bucket}
	unreadable := 0
	budget := s3Budget(r)
	cut := false
	for _, section := range sections {
		m, e := s.setting(r, section)
		if e != nil {
			return gpp.ToolResult{}, e
		}
		if m["state"] == "not readable" {
			unreadable++
		}
		if rules, ok := m["rules"].([]any); ok {
			shown := 0
			for _, rule := range rules {
				budget -= len(raw(rule))
				if budget < 0 {
					break
				}
				shown++
			}
			if shown < len(rules) {
				cut = true
				m["ruleCount"] = len(rules)
				m["truncated"] = true
				m["rules"] = rules[:shown]
			}
		}
		out[section.name] = m
	}
	notes := []string{}
	if unreadable == len(sections) {
		notes = append(notes, "The credentials could not read any of the requested settings.")
	}
	if cut {
		notes = append(notes, "Rules omitted to fit the response limit. Request one section at a time.")
	}
	if len(notes) > 0 {
		out["notes"] = notes
	}
	res := result(out, fmt.Sprintf("%d settings of %s.", len(sections), s.bucket))
	if cut {
		res.Truncated = true
		res.TruncatedReason = "size_limit"
	}
	return res, nil
}
func (s *s3) setting(r *request, sec s3Section) (obj, error) {
	q := s3Op("GET", s.bucket, "", "")
	q.params.Set(sec.query, "")
	a, e := s.send(r, q, awsauth.Policy(awsauth.Allow("s3:"+sec.operation, s.arn(s.bucket))), 1<<20)
	if e != nil {
		return nil, e
	}
	root, e := a.tree()
	unsupported := obj{"state": "not supported", "message": "This provider does not support the requested bucket setting."}
	if a.status != 200 {
		code := ""
		if root != nil {
			code = root.get("Code")
		}
		switch {
		case a.status == 404 && code != "NoSuchBucket":
			return obj{"state": "absent", "message": "The bucket has no configuration for this setting."}, nil
		case a.status == 403 && !slices.Contains([]string{"InvalidAccessKeyId", "SignatureDoesNotMatch", "ExpiredToken", "InvalidToken", "TokenRefreshRequired", "InvalidSecurity", "RequestTimeTooSkewed"}, code):
			return obj{"state": "not readable", "message": "The credentials may not read this setting."}, nil
		case a.status == 405 || a.status == 501 || slices.Contains([]string{"NotImplemented", "MethodNotAllowed", "UnsupportedOperation", "NotSupported"}, code) || s.custom && (code == "InvalidArgument" || code == "InvalidRequest"):
			return unsupported, nil
		default:
			return nil, cmp.Or(a.err(), error(malformed))
		}
	}
	if a.cut {
		return nil, malformed
	}
	if e != nil || root.name != sec.root && root.name != sec.operation+"Response" {
		return unsupported, nil
	}
	out := obj{"state": "read"}
	switch sec.name {
	case "location":
		region := strings.TrimSpace(root.text)
		if !s.custom {
			if region == "" {
				region = "us-east-1"
			} else if region == "EU" {
				region = "eu-west-1"
			}
		}
		if region != "" {
			out["region"] = region
		} else {
			out["message"] = "The provider returned no region."
		}
	case "versioning":
		out["status"] = cmp.Or(root.get("Status"), "Unversioned")
		put(out, "mfaDelete", cmp.Or(root.get("MfaDelete"), root.get("MFADelete")))
	case "objectLock":
		put(out, "objectLockEnabled", root.get("ObjectLockEnabled"))
		if n := root.child("Rule").child("DefaultRetention"); n.name != "" {
			out["defaultRetention"] = s3Tree(n, 1)
		}
	default:
		for k, v := range s3Tree(root, 1) {
			if k != "state" {
				out[k] = v
			}
		}
		if sec.name != "publicAccessBlock" && out["rules"] == nil {
			out["rules"] = []any{}
		}
		if sec.name == "lifecycle" {
			put(out, "transitionDefaultMinimumObjectSize", a.headers.Get("x-amz-transition-default-minimum-object-size"))
		}
	}
	return out, nil
}

var s3Element = regexp.MustCompile("^[A-Za-z][A-Za-z0-9]{0,63}$")
var s3Arrays = map[string]string{"Rule": "rules", "CORSRule": "rules", "Transition": "transitions", "NoncurrentVersionTransition": "noncurrentVersionTransitions", "Tag": "tags", "AllowedHeader": "allowedHeaders", "AllowedMethod": "allowedMethods", "AllowedOrigin": "allowedOrigins", "ExposeHeader": "exposeHeaders", "EncryptionType": "encryptionTypes"}

func s3Tree(n *s3Node, depth int) obj {
	out := obj{}
	if depth > 8 {
		return out
	}
	for _, x := range n.children {
		name := x.name
		if !s3Element.MatchString(name) {
			continue
		}
		key := map[string]string{"ID": "id", "SSEAlgorithm": "sseAlgorithm", "KMSMasterKeyID": "kmsMasterKeyId"}[name]
		if key == "" {
			key = strings.ToLower(name[:1]) + name[1:]
		}
		var v any = x.text
		switch name {
		case "Days", "NoncurrentDays", "NewerNoncurrentVersions", "DaysAfterInitiation", "ObjectSizeGreaterThan", "ObjectSizeLessThan", "MaxAgeSeconds", "Years":
			if num, e := strconv.ParseInt(strings.TrimSpace(x.text), 10, 64); e == nil {
				v = num
			}
		case "ExpiredObjectDeleteMarker", "BucketKeyEnabled", "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets":
			if b, e := strconv.ParseBool(strings.TrimSpace(x.text)); e == nil {
				v = b
			}
		case "Rule", "CORSRule", "Filter", "And", "Tag", "Expiration", "Transition", "NoncurrentVersionExpiration", "NoncurrentVersionTransition", "AbortIncompleteMultipartUpload", "ApplyServerSideEncryptionByDefault", "BlockedEncryptionTypes", "DefaultRetention":
			v = s3Tree(x, depth+1)
		default:
			if len(x.children) > 0 {
				v = s3Tree(x, depth+1)
			}
		}
		if list := s3Arrays[name]; list != "" {
			out[list] = append(array(out[list]), v)
		} else {
			out[key] = v
		}
	}
	return out
}
func (s *s3) test(r *request, health bool) (gpp.TestResult, error) {
	var out gpp.TestResult
	if health {
		q := s3Op("GET", "", "", "")
		if !s.custom {
			q.params.Set("max-buckets", "1")
			q.params.Set("bucket-region", s.region)
		}
		a, e := s.send(r, q, awsauth.Policy(awsauth.Allow("s3:ListAllMyBuckets")), 65536)
		if e != nil {
			return out, e
		}
		if a.status == 403 {
			if root, e := a.tree(); e == nil && root.get("Code") == "AccessDenied" {
				return out, nil
			}
		}
		return out, a.err()
	}
	storage := "Amazon S3"
	meta := obj{"region": s.region}
	if !s.custom {
		start := time.Now()
		id, account, e := s.Identity(r.ctx, r.s, awsauth.Policy(awsauth.Allow("s3:ListAllMyBuckets")))
		if e != nil {
			return out, e
		}
		out.Identity = id
		s.owner = account
		s.remember(account)
		meta["account"] = account
		out.Checks = append(out.Checks, gpp.TestCheck{Name: "identity", Detail: id, OK: true, Ms: time.Since(start).Milliseconds()})
	} else {
		storage = s.base.Host
	}
	start := time.Now()
	rows, _, e := s.bucketsPage(r, "", "")
	visible := 0
	for _, b := range rows {
		if s.allowed(get(b, "name")) {
			visible++
		}
	}
	if e != nil {
		tried := 0
		for _, name := range s.buckets {
			if !s.allowed(name) {
				continue
			}
			a, err := s.send(r, s3Op("HEAD", name, "", ""), awsauth.Policy(awsauth.Allow("s3:ListBucket", s.arn(name))), 0)
			if err == nil && a.status == 200 {
				visible++
			}
			tried++
			if tried >= 5 {
				break
			}
		}
		if visible == 0 {
			return out, e
		}
	}
	out.Checks = append(out.Checks, gpp.TestCheck{Name: "buckets", Detail: fmt.Sprintf("%d visible buckets", visible), OK: true, Ms: time.Since(start).Milliseconds()})
	out.ServerVersion = storage + " · " + s.region
	meta["serverVersion"] = out.ServerVersion
	out.MetadataUpdate = raw(meta)
	mode := "none"
	if s.Spec.RoleARN != "" && !s.NoPolicy {
		mode = "generated per call"
	}
	out.Permissions = &gpp.TestPermissions{Level: "UNKNOWN", Read: "Bucket settings, listings, metadata, tags and bounded reads", Details: raw(obj{"sessionPolicy": mode})}
	warn := func(code, field, text string) {
		out.Hints = append(out.Hints, gpp.TestHint{Severity: "WARNING", Code: "s3." + code, Field: field, Text: text})
	}
	if s.base.Scheme == "http" {
		warn("http", "/endpoint", "Use HTTPS to protect data in transit.")
	}
	if visible == 0 {
		warn("no-buckets", "/buckets", "No visible buckets match the connection.")
	}
	if !s.custom && s.Spec.RoleARN == "" {
		warn("no-role", "/credentials/roleArn", "Use an assumed role with scoped permissions.")
	}
	if s.NoPolicy && s.Spec.RoleARN != "" {
		warn("no-session-policy", "/credentials/sessionPolicy", "This role has no generated session policy.")
	}
	return out, nil
}
func (s *s3) describe(name string) obj {
	out := obj{"storage": "Amazon S3", "region": s.region, "addressing": "virtual-hosted style", "buckets": s.entries, "reads": "List buckets, read bucket settings, list objects or versions, inspect tags and metadata, or read bounded text and binary objects.", "changes": "Each object write, copy, tag replacement and deletion requires approval of the exact request."}
	if s.custom {
		out["storage"] = s.base.String()
	}
	if s.pathStyle {
		out["addressing"] = "path style"
	}
	if len(s.buckets) == 0 {
		out["buckets"] = "Every bucket of the credentials' own account"
		if s.custom {
			out["buckets"] = "Every bucket the credentials may read"
		}
	} else if !s.custom {
		out["bucketOwners"] = "A bucket listed as name@account must belong to that account, one listed as name@any to any account, every other bucket to the credentials' own account."
	}
	if name != "" {
		out["bucket"] = "Call s3_list_objects with bucket " + name + "."
	}
	return out
}
func (s *s3) suggest(r *request, _ gpp.SuggestScope) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	token := ""
	var names []string
	for range 5 {
		rows, next, e := s.bucketsPage(r, token, "")
		if e != nil {
			out.Notes = []string{message(e)}
			return out
		}
		for _, v := range rows {
			names = append(names, str(v["name"]))
		}
		token = next
		if next == "" || r.remaining() < time.Second {
			break
		}
	}
	f := options(names, s.base.Host)
	f.Complete = token == ""
	out.Fields["/buckets"] = f
	return out
}

func s3Provider(endpoint string) gpp.Suggestions {
	out := gpp.Suggestions{Fields: map[string]gpp.SuggestedField{}}
	u, e := url.Parse(endpoint)
	if e != nil {
		return out
	}
	host := strings.ToLower(u.Hostname())
	if strings.HasSuffix(host, ".amazonaws.com") || strings.HasSuffix(host, ".amazonaws.com.cn") {
		out.Notes = []string{"For Amazon S3 leave the endpoint empty and specify a region."}
		return out
	}
	for _, rule := range []struct {
		host, region string
		virtual      bool
	}{
		{`[a-z0-9.-]+\.r2\.cloudflarestorage\.com`, "auto", false},
		{`[a-z0-9-]+\.(digitaloceanspaces|vultrobjects)\.com`, "us-east-1", true},
		{`s3\.([a-z0-9-]+)\.(backblazeb2\.com|wasabisys\.com|io\.cloud\.ovh\.net|scw\.cloud)`, "", false},
		{`s3\.wasabisys\.com|[a-z0-9-]+\.linodeobjects\.com`, "us-east-1", false},
		{`([a-z0-9-]+)\.your-objectstorage\.com`, "", true},
		{`[a-z0-9-]+\.compat\.objectstorage\.([a-z0-9-]+)\.oraclecloud\.com`, "", false},
		{`s3\.(?:private\.|direct\.)?([a-z0-9-]+)\.cloud-object-storage\.appdomain\.cloud`, "", false},
		{`storage\.googleapis\.com`, "auto", false},
	} {
		if m := regexp.MustCompile("^(?:" + rule.host + ")$").FindStringSubmatch(host); m != nil {
			region := rule.region
			if region == "" {
				region = m[1]
			}
			set := func(k, v string) { f := options([]string{v}, host); f.Value = v; out.Fields[k] = f }
			set("/region", region)
			if rule.virtual {
				set("/pathStyle", "false")
			}
			break
		}
	}
	return out
}
