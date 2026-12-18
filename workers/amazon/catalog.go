package amazon

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/gaterook/grai/jvm/connectors/aws/src/main/resources/connectors/aws/api"
	"github.com/gaterook/grai/workers/internal/awsauth"
)

type indexEntry struct {
	SDKID, Protocol, IAM, Unsupported string
	Operations, Readonly              int
	Aliases                           []string
}
type serviceIndex struct {
	Revision string
	Services map[string]indexEntry
}
type model struct {
	Name, SDKID, Protocol, Service, SigningName, IAM, Version, XMLNamespace string
	QueryCompatible                                                         int
	Endpoints                                                               []obj
	Operations                                                              map[string]operation
	Shapes                                                                  map[string]shape
}
type operation struct {
	Name                                                                  string
	I, O, HostPrefix, IAM                                                 string
	HTTP                                                                  []any
	Page                                                                  struct{ InputToken, OutputToken, Items, PageSize string }
	RO, NoAuth, DataPlane, Discovery, Checksum, UnsignedPayload, Endpoint int
	Streaming                                                             []string
}
type member struct {
	NS                                                                obj
	S, JSON, XML, EC2, Query, Header, PrefixHeaders, TS               string
	Attr, Req, Label, Host, Payload, Status, QueryParams, Flat, Token int
}
type shape struct {
	NS                   obj
	T, TS, XML, Media    string
	Streaming, Sensitive int
	M                    map[string]member
	Key, Value, Member   member
	order                []string
}

// XML body order is part of some REST APIs. Keep the catalog declaration
// order alongside the member map for these two services.
func (s *shape) ordered(data []byte) {
	d := json.NewDecoder(bytes.NewReader(data))
	_, _ = d.Token()
	for d.More() {
		k, _ := d.Token()
		if k == "m" {
			_, _ = d.Token()
			for d.More() {
				name, _ := d.Token()
				s.order = append(s.order, str(name))
				_ = d.Decode(new(json.RawMessage))
			}
			return
		}
		_ = d.Decode(new(json.RawMessage))
	}
}

var index = sync.OnceValues(func() (*serviceIndex, error) {
	data, e := catalog.Files.ReadFile("index.json")
	if e != nil {
		return nil, malformed
	}
	var idx serviceIndex
	if json.Unmarshal(data, &idx) != nil || len(idx.Services) == 0 {
		return nil, malformed
	}
	return &idx, nil
})
var models = struct {
	sync.Mutex
	byName map[string]*model
	names  []string
}{byName: map[string]*model{}}

func spelling(s string) string {
	return strings.NewReplacer("-", "", "_", "", " ", "").Replace(strings.ToLower(strings.TrimSpace(s)))
}
func service(name string) (*model, error) {
	idx, e := index()
	if e != nil {
		return nil, e
	}
	name = strings.ToLower(strings.TrimSpace(name))
	entry, ok := idx.Services[name]
	if !ok {
		key := spelling(name)
		name = ""
		for n, item := range idx.Services {
			if spelling(n) != key && !slices.ContainsFunc(item.Aliases, func(v string) bool { return spelling(v) == key }) {
				continue
			}
			if name != "" {
				return nil, invalid
			}
			name = n
			entry = item
		}
	}
	if name == "" || entry.Unsupported != "" {
		return nil, invalid
	}
	models.Lock()
	defer models.Unlock()
	if m := models.byName[name]; m != nil {
		return m, nil
	}
	f, e := catalog.Files.Open("services/" + name + ".json.gz")
	if e != nil {
		return nil, malformed
	}
	defer f.Close()
	z, e := gzip.NewReader(f)
	if e != nil {
		return nil, malformed
	}
	defer z.Close()
	data, e := io.ReadAll(io.LimitReader(z, 8<<20))
	if e != nil {
		return nil, malformed
	}
	var m model
	if json.Unmarshal(data, &m) != nil || m.Name != name || len(m.Operations) == 0 {
		return nil, malformed
	}
	if m.Protocol == "restXml" {
		var doc struct{ Shapes map[string]json.RawMessage }
		if json.Unmarshal(data, &doc) != nil {
			return nil, malformed
		}
		for k, s := range m.Shapes {
			if len(s.M) > 0 {
				s.ordered(doc.Shapes[k])
				m.Shapes[k] = s
			}
		}
	}
	for k, o := range m.Operations {
		o.Name = k
		m.Operations[k] = o
	}
	if len(models.names) >= 12 {
		delete(models.byName, models.names[0])
		models.names = models.names[1:]
	}
	models.names = append(models.names, name)
	models.byName[name] = &m
	return &m, nil
}
func (m *model) shape(ref string) shape {
	if typ, ok := strings.CutPrefix(ref, "#"); ok {
		return shape{T: typ}
	}
	return m.Shapes[ref]
}
func (m *model) operation(name string) (operation, error) {
	if op, ok := m.Operations[name]; ok {
		return op, nil
	}
	var op operation
	for k, v := range m.Operations {
		if spelling(k) == spelling(name) {
			if op.Name != "" {
				return operation{}, invalid
			}
			op = v
		}
	}
	if op.Name == "" {
		return op, invalid
	}
	return op, nil
}
func (m *model) iamAction(op operation) string {
	if m.IAM == "apigateway" && len(op.HTTP) > 0 {
		return "apigateway:" + str(op.HTTP[0])
	}
	return m.IAM + ":" + cmp.Or(op.IAM, op.Name)
}

var (
	readVerb   = regexp.MustCompile("^(Describe|List|Get|BatchGet|Search|Lookup)([A-Z0-9].*)?$")
	credential = regexp.MustCompile("(?i)^(Get|Create|Generate|Request|Issue|Download|Reset)\\w*?(Credentials?|Token|Password|AccessKey|KeyPair|Presigned\\w*Url|EmbedUrl\\w*|StreamingUrl|LoginUrl|AccessDetails|StreamKey)(For\\w+|With\\w+)?$")
	apiRegion  = regexp.MustCompile("^(us|eu|ap|sa|ca|me|af|il|mx|cn|us-gov)-[a-z]+-[0-9]+$")
)

func (m *model) access(op operation) (bool, error) {
	key := m.Name + "." + op.Name
	if deniedService[m.Name] || deniedOperation[key] || op.NoAuth != 0 || op.DataPlane != 0 || op.Discovery != 0 || op.Checksum != 0 || op.UnsignedPayload != 0 || len(op.Streaming) > 0 || credential.MatchString(op.Name) && !strings.HasSuffix(op.Name, "ChangeToken") || strings.HasPrefix(op.Name, "Assume") && strings.Contains(op.Name, "Role") {
		return false, denied
	}
	return !explicitChange[key] && (op.RO == 1 || readVerb.MatchString(op.Name) || explicitRead[key]), nil
}

type endpoint struct{ url, region, service string }

func (m *model) endpoint(op operation, region string) (endpoint, error) {
	if op.Endpoint < 0 || op.Endpoint >= len(m.Endpoints) || !apiRegion.MatchString(region) {
		return endpoint{}, denied
	}
	group := m.Endpoints[op.Endpoint]
	ent := object(object(group["regions"])[region])
	if ent == nil {
		ent = object(group[awsauth.Partition(region)])
	}
	if ent["error"] != nil || !strings.HasPrefix(get(ent, "url"), "https://") {
		return endpoint{}, denied
	}
	sub := func(s string) string { return strings.ReplaceAll(s, "{region}", region) }
	return endpoint{sub(get(ent, "url")), sub(cmp.Or(get(ent, "signingRegion"), region)), cmp.Or(get(ent, "signingName"), m.SigningName)}, nil
}

// exactPolicy is used for the approved version of one Lambda function.
// Other reads use the model's IAM action and the service's read verbs so
// operations requiring related reads can run in the same restricted session.
func (m *model) exactPolicy(op operation, resources []string) string {
	return m.sessionPolicy(op, resources, false)
}
func (m *model) policy(op operation, resources []string) string {
	read, e := m.access(op)
	return m.sessionPolicy(op, resources, e == nil && read)
}
func (m *model) sessionPolicy(op operation, resources []string, read bool) string {
	action := m.iamAction(op)
	d := maps.Clone(sessionDeny)
	for key := range deniedOperation {
		if n, ok := strings.CutPrefix(key, m.Name+"."); ok && m.IAM != "apigateway" {
			if op, ok := m.Operations[n]; ok {
				d[m.iamAction(op)] = true
			}
		}
	}
	allow := action
	if !read {
		delete(d, action)
	} else if m.IAM != "apigateway" {
		if readVerb.MatchString(cmp.Or(op.IAM, op.Name)) {
			allow = ""
		}
		for _, verb := range []string{"Describe", "List", "Get", "BatchGet", "Search", "Lookup"} {
			allow += " " + m.IAM + ":" + verb + "*"
		}
	}
	return awsauth.Policy(awsauth.Allow(allow, resources...), awsauth.Deny(strings.Join(slices.Sorted(maps.Keys(d)), " ")))
}
