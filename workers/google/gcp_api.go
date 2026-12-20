package google

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/gaterook/grai/internal/worker"
)

var (
	cloudAPIID      = regexp.MustCompile("^[a-z][a-z0-9]{1,62}$")
	cloudAPIVersion = regexp.MustCompile("^v[0-9][a-z0-9.]{0,15}$")
	cloudMethodID   = regexp.MustCompile("^[A-Za-z][A-Za-z0-9]*([.][A-Za-z][A-Za-z0-9]*){0,11}$")
	cloudParam      = regexp.MustCompile("^[A-Za-z$][A-Za-z0-9_.$-]{0,99}$")
	cloudSecretWord = regexp.MustCompile("(?i)(token|secret|password|credential|signedurl)")
	cloudTemplate   = regexp.MustCompile("[{]([+]?)([A-Za-z0-9_.$-]+)[}]")
	cloudReserved   = regexp.MustCompile("^[A-Za-z0-9._~!$&'()*+,;=@/-]+$")
	cloudDigest     = regexp.MustCompile("@sha256:[0-9a-f]{64}")
	cloudHost       = regexp.MustCompile("^[a-z0-9-]+([.][a-z0-9-]+)*[.]googleapis[.]com$")
	cloudPrefix     = regexp.MustCompile("^v[0-9][a-z0-9.]*/")
)

type cloudMethod struct {
	service, version, key, last string
	projects                    []string
	params                      obj
	body                        obj
	collection                  bool
}

func (m cloudMethod) allowed() bool {
	full := m.service + "." + m.key
	if slices.Contains(cloudDeniedAPIs, m.service) || slices.Contains(cloudDeniedMethods, full) || slices.Contains(cloudSecretMethods, m.last) || cloudSecretWord.MatchString(m.last) {
		return false
	}
	for _, plane := range cloudDedicated {
		if full == plane || strings.HasSuffix(plane, ".") && strings.HasPrefix(full, plane) {
			return false
		}
	}
	return true
}
func (c *cloud) methodPlan(r *request) error {
	m := &c.api
	m.service = str(r.args["service"])
	m.version = str(r.args["version"])
	key := str(r.args["method"])
	if !cloudAPIID.MatchString(m.service) || m.version != "" && !cloudAPIVersion.MatchString(m.version) || !cloudMethodID.MatchString(key) || len(key) > 200 {
		return invalid
	}
	m.key = strings.TrimPrefix(key, m.service+".")
	m.last = m.key[strings.LastIndexByte(m.key, '.')+1:]
	m.collection = strings.HasPrefix(m.last, "list") || strings.HasPrefix(m.last, "aggregatedList") || strings.HasPrefix(m.last, "search")
	if !m.allowed() || !c.allows(m.service) {
		return denied
	}
	params := object(r.args["params"])
	if len(params) > 40 || r.args["params"] != nil && params == nil {
		return invalid
	}
	m.params = obj{}
	scoped := false
	for k, v := range params {
		if !cloudParam.MatchString(k) {
			return invalid
		}
		if slices.Contains(cloudForbidden, k) {
			if k == "alt" && v == "json" {
				continue
			}
			return denied
		}
		if v == nil {
			continue
		}
		values := array(v)
		if values == nil {
			values = []any{v}
		}
		if len(values) > 50 {
			return invalid
		}
		for _, x := range values {
			switch x.(type) {
			case string, json.Number, bool:
			default:
				return invalid
			}
			value := fmt.Sprint(x)
			if len(value) > 4096 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
				return invalid
			}
			switch k {
			case "project", "projectId", "projectsId":
				if !strings.Contains(value, "/") {
					m.projects = unique(m.projects, value)
					scoped = true
				}
			case "location", "zone", "region", "locationsId", "zonesId", "regionsId":
				if !strings.Contains(value, "/") && !c.locationAllowed(value) {
					return denied
				}
			case "bucket":
				if m.service == "storage" && bucketName.MatchString(value) {
					scoped = true
				}
			}
			ok, e := c.checkSegments(value)
			if e != nil {
				return e
			}
			scoped = scoped || ok
		}
		m.params[k] = v
	}
	for _, project := range m.projects {
		if !cloudProject.MatchString(project) || !c.owns(project) && !c.parents() {
			return denied
		}
	}
	if !scoped {
		return denied
	}
	if r.args["body"] != nil {
		m.body = object(r.args["body"])
		cap := r.limits.MaxRequestBytes
		if cap < 1 {
			cap = 1 << 20
		}
		if m.body == nil || int64(len(raw(m.body))) > cap {
			return invalid
		}
	}
	r.write = r.op == "api_change"
	r.preview.Target = m.service + " " + m.key
	r.preview.Summary = m.service + " " + m.key + " on " + r.conn.Name
	r.preview.Kind = "CODE"
	r.preview.Language = "json"
	r.preview.Text = string(raw(r.args))
	return nil
}
func (c *cloud) locationAllowed(v string) bool {
	if v == "-" || v == "*" {
		return len(c.regions) == 0
	}
	return c.region(v)
}
func (c *cloud) checkSegments(value string) (bool, error) {
	scoped := false
	parts := strings.Split(value, "/")
	for i := 0; i+1 < len(parts); i++ {
		key := parts[i]
		v, _, _ := strings.Cut(parts[i+1], ":")
		switch key {
		case "projects":
			if !cloudProject.MatchString(v) {
				return false, denied
			}
			c.api.projects = unique(c.api.projects, v)
			scoped = true
		case "folders", "organizations":
			if !slices.Contains(c.scopes, key+"/"+v) {
				return false, denied
			}
			scoped = true
		case "billingAccounts":
			return false, denied
		case "locations", "zones", "regions":
			if !c.locationAllowed(v) {
				return false, denied
			}
		}
	}
	return scoped, nil
}
func discovery(r *request, endpoint string) (obj, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || !cloudHost.MatchString(u.Host) || r.s.Do == nil {
		return nil, denied
	}
	req, e := http.NewRequestWithContext(r.ctx, "GET", endpoint, nil)
	if e != nil {
		return nil, invalid
	}
	// Discovery documents are public. Never attach a credential to the directory
	// or to a URL returned by it.
	req.Header.Set("Accept", "application/json")
	resp, e := r.s.Do(req)
	if e != nil {
		return nil, failed
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, failed
	}
	const limit = 16 << 20
	data, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if e != nil {
		return nil, malformed
	}
	// A cut document would only fail to parse: say why instead.
	if len(data) > limit {
		return nil, worker.PublicError("The Google API discovery document is larger than 16 MiB and cannot be read.")
	}
	var doc obj
	if e := decode(data, &doc); e != nil {
		return nil, e
	}
	if doc == nil {
		return nil, malformed
	}
	return doc, nil
}
func (m *cloudMethod) find(doc obj, depth int) obj {
	if depth > 20 {
		return nil
	}
	for _, method := range object(doc["methods"]) {
		if text(method, "id") == m.service+"."+m.key {
			return object(method)
		}
	}
	for _, resource := range object(doc["resources"]) {
		if method := m.find(object(resource), depth+1); method != nil {
			return method
		}
	}
	return nil
}
func (m *cloudMethod) discover(r *request) (obj, obj, error) {
	directory := "https://www.googleapis.com/discovery/v1/apis?name=" + m.service
	if m.version == "" {
		directory += "&preferred=true"
	}
	index, e := discovery(r, directory)
	if e != nil {
		return nil, nil, e
	}
	for _, item := range array(index["items"]) {
		version := text(item, "version")
		if text(item, "name") != m.service || !cloudAPIVersion.MatchString(version) || m.version == "" && at(item, "preferred") != true || m.version != "" && version != m.version {
			continue
		}
		doc, e := discovery(r, text(item, "discoveryRestUrl"))
		if e != nil {
			return nil, nil, e
		}
		if doc["name"] != nil && doc["name"] != m.service || doc["version"] != nil && doc["version"] != version {
			return nil, nil, denied
		}
		m.version = version
		if method := m.find(doc, 0); method != nil {
			return doc, method, nil
		}
	}
	return nil, nil, invalid
}
func cloudParameter(value string, definition obj) bool {
	if p := str(definition["pattern"]); p != "" {
		if match, e := regexp.Compile(p); e == nil && !match.MatchString(value) {
			return false
		}
	}
	return true
}
func (m *cloudMethod) build(doc, method obj) (string, string, error) {
	root := str(doc["rootUrl"])
	servicePath := str(doc["servicePath"])
	template := str(method["path"])
	u, e := url.Parse(root)
	if e != nil || root != "https://"+u.Host+"/" || !cloudHost.MatchString(u.Host) || template == "" {
		return "", "", denied
	}
	for _, path := range []string{servicePath, template} {
		if strings.HasPrefix(path, "/") || strings.Contains(path, "..") || strings.Contains(path, "//") || strings.ContainsAny(path, "?#%\\") {
			return "", "", denied
		}
	}
	defs := object(method["parameters"])
	used := map[string]bool{}
	var b strings.Builder
	offset := 0
	for _, i := range cloudTemplate.FindAllStringSubmatchIndex(template, -1) {
		b.WriteString(template[offset:i[0]])
		name := template[i[4]:i[5]]
		v := m.params[name]
		value := fmt.Sprint(v)
		if v == nil || array(v) != nil || value == "" || value == "." || value == ".." || !cloudParameter(value, object(defs[name])) {
			return "", "", invalid
		}
		if i[3] > i[2] {
			if !cloudReserved.MatchString(cloudDigest.ReplaceAllString(value, "@sha256-digest")) {
				return "", "", invalid
			}
			for _, part := range strings.Split(value, "/") {
				if part == "" || part == "." || part == ".." {
					return "", "", invalid
				}
			}
			b.WriteString(value)
		} else {
			if len(value) > 1024 {
				return "", "", invalid
			}
			b.WriteString(strings.ReplaceAll(url.QueryEscape(value), "+", "%20"))
		}
		used[name] = true
		offset = i[1]
	}
	b.WriteString(template[offset:])
	path := b.String()
	if strings.ContainsAny(path, "{}") {
		return "", "", invalid
	}
	q := url.Values{}
	for k, v := range m.params {
		if used[k] {
			continue
		}
		def := object(defs[k])
		if k != "fields" && k != "prettyPrint" && (def == nil || def["location"] != nil && def["location"] != "query") {
			return "", "", invalid
		}
		values := array(v)
		if values == nil {
			values = []any{v}
		} else if def["repeated"] != true {
			return "", "", invalid
		}
		for _, x := range values {
			value := fmt.Sprint(x)
			if !cloudParameter(value, def) {
				return "", "", invalid
			}
			q.Add(k, value)
		}
	}
	for k, def := range defs {
		if at(def, "required") == true && m.params[k] == nil {
			return "", "", invalid
		}
	}
	addr := root + servicePath + path
	if len(q) > 0 {
		addr += "?" + strings.ReplaceAll(q.Encode(), "+", "%20")
	}
	resource := cloudPrefix.ReplaceAllString(path, "")
	if i := strings.LastIndexByte(resource, ':'); i > strings.LastIndexByte(resource, '/') {
		resource = resource[:i]
	}
	return addr, resource, nil
}
func cloudFullName(api, path string) string {
	if api == "sqladmin" {
		api = "cloudsql"
	}
	if api == "storage" && strings.HasPrefix(path, "b/") {
		path = strings.Replace(strings.TrimPrefix(path, "b/"), "/o/", "/objects/", 1)
	}
	return "//" + api + ".googleapis.com/" + path
}
func (c *cloud) resolveMethod(r *request) (obj, error) {
	m := &c.api
	doc, method, e := m.discover(r)
	if e != nil {
		return nil, e
	}
	verb := str(method["httpMethod"])
	switch verb {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
	default:
		return nil, denied
	}
	read := verb == "GET" || verb == "POST" && slices.Contains(cloudReadPosts, m.last)
	if read == r.write || m.body != nil && (verb == "GET" || r.write && method["request"] == nil) {
		return nil, denied
	}
	if m.body == nil && verb != "GET" && (method["request"] != nil || read) {
		m.body = obj{}
	}
	addr, path, e := m.build(doc, method)
	if e != nil {
		return nil, e
	}
	scoped, e := c.checkSegments(path)
	if e != nil {
		return nil, e
	}
	for _, project := range m.projects {
		if e := c.requireProject(r, project); e != nil {
			return nil, e
		}
		scoped = true
	}
	if m.service == "storage" && strings.HasPrefix(path, "b/") {
		bucket, _, _ := strings.Cut(strings.TrimPrefix(path, "b/"), "/")
		if e := c.requireBucket(r, bucket); e != nil {
			return nil, e
		}
		scoped = true
	}
	if !scoped || !m.collection && !c.resource(cloudFullName(m.service, path)) {
		return nil, denied
	}
	pinned := obj{"method": verb, "url": addr, "version": m.version}
	if m.body != nil {
		pinned["body"] = m.body
	}
	return pinned, nil
}

// cloudUnconfirmed reports an approved change whose request ended as
// mayHaveApplied says: Google may have applied it, so it must be checked
// before it is retried.
const cloudUnconfirmed = worker.PublicError("Google did not confirm this change. Check it before retrying.")

func (c *cloud) callMethod(r *request) (obj, error) {
	m := &c.api
	pin, e := c.resolveMethod(r)
	if e != nil {
		return nil, e
	}
	if r.write && !reflect.DeepEqual(r.state, pin) {
		return nil, denied
	}
	if e := c.quota(r, "api"); e != nil {
		return nil, e
	}
	verb, endpoint := str(pin["method"]), str(pin["url"])
	data, status, e := r.call(verb, endpoint, pin["body"])
	if e != nil {
		// An approved change may have been applied although Google answered it
		// with an error status such as 503 or 499, with an answer that cannot
		// be read (cut, over the size cap or the JSON budget, or not valid
		// JSON), or not at all after its request was written. Any other error
		// status, such as 403 or 501, whatever its body holds, remains a
		// rejection, and a request that failed before it was written remains a
		// failure. mayHaveApplied tells them apart.
		if r.write && mayHaveApplied(status, e) {
			return nil, cloudUnconfirmed
		}
		return nil, e
	}
	hidden := 0
	if !r.write && (len(c.resources) > 0 || len(c.regions) > 0) {
		hidden = c.filter(data)
	}
	masked := cloudRedact(data, "")
	notes := []string{}
	if strings.Contains(str(data["name"]), "/operations/") {
		notes = append(notes, "Follow this operation with gcp_api_read until done is true.")
	}
	u, _ := url.Parse(endpoint)
	out := obj{"provider": "gcp", "service": m.service, "version": m.version, "method": m.key, "httpMethod": verb, "request": verb + " " + u.RequestURI(), "data": data, "hiddenByPolicy": hidden, "masked": masked, "truncated": false, "notes": notes}
	for len(raw(out)) > r.budget() {
		out["truncated"] = true
		out["truncatedReason"] = "size_limit"
		delete(data, "nextPageToken")
		if !cloudShrink(data) {
			out["data"] = obj{"note": "Reduce params.pageSize or select fewer fields."}
			break
		}
	}
	return out, nil
}
func cloudShrink(data obj) bool {
	var owner obj
	var field string
	maxLen := 0
	var visit func(obj)
	visit = func(v obj) {
		for k, item := range v {
			if n := len(array(item)); n > maxLen {
				maxLen = n
				owner = v
				field = k
			}
			if child := object(item); child != nil {
				visit(child)
			}
		}
	}
	visit(data)
	if maxLen == 0 {
		return false
	}
	owner[field] = array(owner[field])[:maxLen/2]
	return true
}

func (c *cloud) filter(data obj) int {
	hidden := 0
	for k, v := range data {
		if child := object(v); child != nil {
			hidden += c.filter(child)
			continue
		}
		list := array(v)
		if list == nil {
			continue
		}
		kept := list[:0]
		for _, item := range list {
			name, link := text(item, "name"), text(item, "selfLink")
			if i := strings.Index(link, "/projects/"); strings.HasPrefix(link, "https://") && i > 0 {
				name = link[i+1:]
			}
			if strings.HasPrefix(name, "projects/") || strings.HasPrefix(name, "folders/") || strings.HasPrefix(name, "organizations/") {
				name = cloudFullName(c.api.service, name)
			}
			if c.api.service == "storage" && name != "" && !strings.HasPrefix(name, "//") {
				if bucket := text(item, "bucket"); bucket != "" {
					name = "//storage.googleapis.com/" + bucket + "/objects/" + name
				} else {
					name = "//storage.googleapis.com/" + name
				}
			}
			if strings.HasPrefix(name, "//") {
				location := cloudLocation(name)
				for _, key := range []string{"location", "zone", "region"} {
					if location == "" {
						location = fsLast(text(item, key))
					}
				}
				if !c.resource(name) || location != "" && !c.region(location) {
					hidden++
					continue
				}
			}
			hidden += c.filter(object(item))
			kept = append(kept, item)
		}
		data[k] = kept
	}
	return hidden
}
