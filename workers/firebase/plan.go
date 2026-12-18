// Package firebase implements Firebase Realtime Database over its REST API.
package firebase

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
)

const (
	read      = "rtdb_get"
	rules     = "rtdb_read_rules"
	write     = "rtdb_write"
	invalid   = worker.PublicError("Invalid Realtime Database arguments.")
	denied    = worker.PublicError("Path outside the connection's allowed top-level keys.")
	tooLarge  = worker.PublicError("The request exceeds the endpoint limit.")
	badConfig = worker.PublicError("Invalid Firebase database URL, credentials, path restrictions or emulator.")
	rootWrite = worker.PublicError("Only targeted updates can write at the database root.")
)

var (
	databaseHost = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)$`)
	emulatorURL  = regexp.MustCompile(`^https?://(?:localhost|127\.0\.0\.1|\[::1\]):[1-9][0-9]{0,4}/?$`)
	accountName  = regexp.MustCompile(`^[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com$`)
)

type object = map[string]any

func encode(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
func decode(raw []byte, v any) error {
	if !json.Valid(raw) {
		return invalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return d.Decode(v)
}

type config struct {
	DatabaseURL string
	Paths       []string
	Advanced    struct{ Emulator string }
	Credentials struct {
		Source, Impersonate string
		LifetimeSeconds     int
	}
	host, origin, namespace string
}

func settings(conn gpp.ConnectionConfig) (config, error) {
	var c config
	var fields map[string]json.RawMessage
	if json.Unmarshal(conn.Config, &fields) != nil || len(fields["credentials"]) == 0 || string(fields["credentials"]) == "null" || json.Unmarshal(conn.Config, &c) != nil {
		return c, badConfig
	}
	u, err := url.Parse(c.DatabaseURL)
	if err != nil || u.Scheme != "https" || u.User != nil || !databaseHost.MatchString(strings.ToLower(u.Host)) ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || strings.ContainsAny(c.DatabaseURL, "?#") {
		return c, badConfig
	}
	c.host = strings.ToLower(u.Host)
	c.origin = "https://" + c.host
	c.namespace, _, _ = strings.Cut(c.host, ".")
	for _, glob := range c.Paths {
		if !validKey(strings.ReplaceAll(glob, "?", "*")) {
			return c, badConfig
		}
	}
	if em := c.Advanced.Emulator; em != "" {
		if conn.Env != gpp.EnvDev || !emulatorURL.MatchString(em) {
			return c, badConfig
		}
		uri, _ := url.Parse(em)
		if _, err := strconv.ParseUint(uri.Port(), 10, 16); err != nil {
			return c, badConfig
		}
		c.origin = strings.TrimSuffix(em, "/")
	}
	cr := &c.Credentials
	if cr.Source == "" {
		cr.Source = "adc"
	}
	if cr.LifetimeSeconds == 0 {
		cr.LifetimeSeconds = 900
	}
	if cr.Source != "adc" && cr.Source != "serviceAccountKey" || cr.Impersonate != "" && !accountName.MatchString(cr.Impersonate) || cr.LifetimeSeconds < 300 || cr.LifetimeSeconds > 3600 {
		return c, badConfig
	}
	return c, nil
}

func (c config) allows(top string) bool {
	if len(c.Paths) == 0 {
		return true
	}
	for _, pattern := range c.Paths {
		if ok, _ := path.Match(pattern, top); ok {
			return true
		}
	}
	return false
}
func validKey(key string) bool {
	return key != "" && len(key) <= 768 && utf8.ValidString(key) && !strings.ContainsAny(key, ".$[]/\\#?%") && strings.IndexFunc(key, unicode.IsControl) < 0
}
func keys(p string, relative bool) ([]string, error) {
	if !relative {
		if p == "" || p == "/" {
			return nil, nil
		}
		p = strings.TrimPrefix(p, "/")
	}
	parts := strings.Split(p, "/")
	if len(parts) > 32 {
		return nil, invalid
	}
	for _, k := range parts {
		if !validKey(k) {
			return nil, invalid
		}
	}
	return parts, nil
}
func validValue(v any, depth int) bool {
	if depth > 32 {
		return false
	}
	switch x := v.(type) {
	case object:
		for k, item := range x {
			if !validKey(k) && k != ".sv" && k != ".priority" && k != ".value" || !validValue(item, depth+1) {
				return false
			}
		}
	case []any:
		for _, item := range x {
			if !validValue(item, depth+1) {
				return false
			}
		}
	case json.Number:
		n, err := x.Float64()
		return err == nil && !math.IsInf(n, 0)
	}
	return true
}

type request struct {
	config
	method, operation, tool, location, address string
	shallow, ordered                           bool
	args, payload                              object
	body                                       []byte
}

func plan(conn gpp.ConnectionConfig, tool string, raw json.RawMessage, limits gpp.Limits) (request, error) {
	c, err := settings(conn)
	r := request{config: c, tool: tool, method: "GET"}
	if err != nil {
		return r, err
	}
	if decode(raw, &r.args) != nil || r.args == nil {
		return r, invalid
	}
	text, ok := r.args["path"].(string)
	if !ok && (r.args["path"] != nil || tool == write) {
		return r, invalid
	}
	parts, err := keys(text, false)
	if err != nil {
		return r, err
	}
	if len(parts) > 0 && !c.allows(parts[0]) {
		return r, denied
	}
	r.location = "/" + strings.Join(parts, "/")
	r.payload = object{"tool": tool, "arguments": r.args}
	q := url.Values{}
	if c.Advanced.Emulator != "" {
		q.Set("ns", c.namespace)
	}
	switch tool {
	case rules:
		if len(c.Paths) > 0 {
			return r, denied
		}
		r.location = "/.settings/rules"
	case read:
		err = r.readQuery(q, limits.MaxRows)
	case write:
		err = r.mutation(q, len(parts), limits.MaxRequestBytes)
	default:
		return r, invalid
	}
	if err != nil {
		return r, err
	}
	u, _ := url.Parse(c.origin)
	u.Path = r.location + ".json"
	u.RawQuery = q.Encode()
	r.address = u.String()
	return r, nil
}
func (r *request) readQuery(q url.Values, rows int) error {
	a := r.args
	if v := a["orderBy"]; v != nil {
		order, ok := v.(string)
		if !ok {
			return invalid
		}
		if order != "$key" && order != "$value" && order != "$priority" {
			if _, err := keys(order, true); err != nil {
				return err
			}
		}
		q.Set("orderBy", string(encode(order)))
		r.ordered = true
	}
	for _, k := range []string{"limitToFirst", "limitToLast"} {
		if a[k] == nil {
			continue
		}
		x, ok := a[k].(json.Number)
		n, err := x.Int64()
		if !ok || err != nil || n < 1 || n > math.MaxInt32 || !r.ordered {
			return invalid
		}
		if rows > 0 {
			n = min(n, int64(rows))
		}
		q.Set(k, strconv.FormatInt(n, 10))
	}
	for _, k := range []string{"startAt", "endAt", "equalTo"} {
		v, ok := a[k]
		if !ok {
			continue
		}
		if !r.ordered {
			return invalid
		}
		switch x := v.(type) {
		case string:
			if utf8.RuneCountInString(x) > 1024 {
				return invalid
			}
		case nil, bool, json.Number:
			if !validValue(x, 0) {
				return invalid
			}
		default:
			return invalid
		}
		q.Set(k, string(encode(v)))
	}
	if q.Has("limitToFirst") && q.Has("limitToLast") || q.Has("equalTo") && (q.Has("startAt") || q.Has("endAt")) {
		return invalid
	}
	r.shallow = r.location == "/" && !r.ordered
	if a["shallow"] != nil {
		b, ok := a["shallow"].(bool)
		if !ok {
			return invalid
		}
		r.shallow = b
	}
	if r.shallow && r.ordered {
		return invalid
	}
	if r.location == "/" && !r.shallow && len(r.Paths) != 0 {
		return denied
	}
	if r.shallow {
		q.Set("shallow", "true")
	}
	return nil
}
func (r *request) mutation(q url.Values, depth int, maxBytes int64) error {
	r.operation, _ = r.args["operation"].(string)
	r.method = map[string]string{"push": "POST", "update": "PATCH", "set": "PUT", "delete": "DELETE"}[r.operation]
	if r.method == "" {
		return invalid
	}
	if depth == 0 && r.operation != "update" {
		return rootWrite
	}
	r.payload = object{"operation": r.operation, "path": r.location}
	if r.operation != "push" {
		q.Set("print", "silent")
	}
	v, present := r.args["value"]
	switch r.operation {
	case "delete":
		if present {
			return invalid
		}
		return nil
	case "update":
		changes, _ := v.(object)
		if len(changes) == 0 {
			return invalid
		}
		for k, val := range changes {
			child, err := keys(k, true)
			if err != nil || !validValue(val, depth+len(child)) {
				return invalid
			}
			if depth == 0 && !r.allows(child[0]) {
				return denied
			}
		}
	default:
		if r.operation == "push" {
			depth++
		}
		if v == nil || !validValue(v, depth) {
			return invalid
		}
	}
	r.payload["value"] = v
	r.body, _ = json.MarshalIndent(v, "", "  ")
	if maxBytes > 0 && int64(len(r.body)) > maxBytes {
		return tooLarge
	}
	return nil
}

func classify(p gpp.ClassifyParams) gpp.Classification {
	var lim gpp.Limits
	if p.Policy.Limits != nil {
		lim = *p.Policy.Limits
	}
	r, err := plan(p.Connection, p.Call.Tool, p.Call.Arguments, lim)
	if err != nil || p.Call.Template != nil {
		rule := "bad-argument"
		switch {
		case errors.Is(err, badConfig):
			rule = "bad-config"
		case errors.Is(err, denied):
			rule = "path-not-allowed"
		case errors.Is(err, tooLarge):
			rule = "too-large"
		case errors.Is(err, rootWrite):
			rule = "root-write"
		}
		if err == nil {
			err = invalid
		}
		return gpp.Classification{Kind: gpp.ClassificationDeny, RuleID: p.Policy.Rule(rule), Reason: err.Error()}
	}
	if r.tool != write {
		return gpp.Classification{Kind: gpp.ClassificationRead}
	}
	return gpp.Classification{Kind: gpp.ClassificationMutation, Reason: fmt.Sprintf("%s at %s changes data", r.operation, r.location), Facts: encode(object{"operation": r.operation, "path": r.location})}
}
