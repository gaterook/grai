package logs

import (
	"context"
	"regexp"
	"strings"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

var awsDomain = regexp.MustCompile(`^[a-z0-9-]+\.([a-z]{2}(?:-[a-z]+)+-\d+)\.(es|aoss)\.amazonaws\.com(?:\.cn)?$`)
var logIndex = regexp.MustCompile(`^[a-z0-9][a-z0-9._*-]{0,254}$`)
var logField = regexp.MustCompile(`^[@A-Za-z0-9_][@A-Za-z0-9_.-]{0,254}$`)

type searchSettings struct {
	indices, labels                                     []string
	timestamp, message, severity, scope, signingService string
	credentials                                         awsauth.Spec
}

func getOr(m obj, key, fallback string) string {
	if v := field(m, key); v != "" {
		return v
	}
	return fallback
}
func texts(v any) []string {
	var a []string
	for _, value := range array(v) {
		if s, ok := value.(string); ok && strings.TrimSpace(s) != "" {
			a = append(a, strings.TrimSpace(s))
		}
	}
	return a
}

func (s *config) openSearch() error {
	m := s.settings
	full := getOr(m, "apiAccess", "full") == "full"
	o := searchSettings{indices: texts(m["indices"]), labels: texts(m["labelFields"]), timestamp: getOr(m, "timestampField", "@timestamp"), message: getOr(m, "messageField", "message"), severity: getOr(m, "severityField", "log.level"), scope: field(m, "scopeQuery")}
	if _, ok := m["indices"]; !ok && full {
		o.indices = []string{"*"}
	}
	if n := len(o.indices); n == 0 || n > 20 {
		return worker.PublicError("Choose 1 to 20 index patterns.")
	}
	for _, i := range o.indices {
		if !(i == "*" && full) && !logIndex.MatchString(i) {
			return worker.PublicError("Invalid log index pattern.")
		}
	}
	if _, ok := m["labelFields"]; !ok {
		o.labels = []string{"service.name", "kubernetes.namespace", "kubernetes.pod.name", "host.name"}
	}
	for _, name := range append([]string{o.timestamp, o.message, o.severity}, o.labels...) {
		if !logField.MatchString(name) {
			return worker.PublicError("Invalid mapped field name.")
		}
	}
	if s.auth == "awsSigV4" {
		auth := object(m["auth"])
		o.signingService = getOr(auth, "awsService", "es")
		if o.signingService != "es" && o.signingService != "aoss" {
			return worker.PublicError("Choose es or aoss as the signing service.")
		}
		var e error
		o.credentials, e = awsauth.Parse(raw(auth["awsCredentials"]), "/auth/awsCredentials", field(auth, "awsRegion"))
		if e != nil {
			return e
		}
	}
	s.search = o
	return nil
}

func (p plan) defaultQuery(q string) obj {
	return obj{"query_string": obj{"query": q, "default_field": p.search.message, "allow_leading_wildcard": false, "analyze_wildcard": false, "lenient": true}}
}

func searchPolicy(write bool) string {
	actions := []string{"es:ESHttpGet", "es:ESHttpHead", "es:ESHttpPost", "aoss:APIAccessAll"}
	if write {
		actions = append(actions, "es:ESHttpPut", "es:ESHttpPatch", "es:ESHttpDelete")
	}
	return string(raw(obj{"Version": "2012-10-17", "Statement": []obj{{"Effect": "Allow", "Action": actions, "Resource": "*"}}}))
}
func suggestProfiles(ctx context.Context, s worker.Session, out *gpp.Suggestions, key, selected string) string {
	names, region, process := awsauth.Profiles(ctx, s.UserHome, selected)
	if len(names) > 0 {
		f := gpp.SuggestedField{Source: "~/.aws", Complete: true}
		for _, n := range names {
			f.Options = append(f.Options, gpp.SuggestedOption{Value: n})
		}
		out.Fields[key] = f
	}
	if process {
		out.Notes = append(out.Notes, "The selected AWS profile runs its local credential_process when connecting.")
	}
	return region
}
func suggestDomain(ctx context.Context, s worker.Session, out *gpp.Suggestions, auth obj, host string) {
	m := awsDomain.FindStringSubmatch(strings.ToLower(host))
	if m == nil && field(auth, "mode") != "awsSigV4" {
		return
	}
	region := suggestProfiles(ctx, s, out, "/auth/awsCredentials/profile", field(object(auth["awsCredentials"]), "profile"))
	source := "~/.aws/config"
	if m != nil {
		region, source = m[1], "the URL"
		out.Fields["/auth/mode"] = offer("awsSigV4", source)
		out.Fields["/auth/awsService"] = offer(m[2], source)
		out.Notes = append(out.Notes, "Sign requests to this Amazon OpenSearch endpoint with AWS credentials.")
	}
	if region != "" {
		out.Fields["/auth/awsRegion"] = offer(region, source)
	}
}
