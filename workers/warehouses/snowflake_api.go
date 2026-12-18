package warehouses

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/google/uuid"
)

const snowAPI = "/api/v2/statements"

var (
	snowAccount = regexp.MustCompile("^([A-Za-z][A-Za-z0-9]{0,254}-[A-Za-z0-9_]{1,255}|[A-Za-z0-9]{1,64}([.][A-Za-z0-9-]{1,64}){0,2})$")
	snowUser    = regexp.MustCompile("^[A-Za-z0-9_.@$+-]{1,255}$")
	snowGlob    = regexp.MustCompile("^[A-Za-z0-9_$*]{1,255}$")
	snowHandle  = regexp.MustCompile("^[A-Za-z0-9-]{1,128}$")
	snowToken   = regexp.MustCompile("^[!-~]+$")
)

type snowflake struct {
	Account, User, Warehouse, Role, Database, Schema string
	PrivateLink                                      bool
	Authentication                                   struct{ Method string }
	Advanced                                         struct{ StatementTimeoutSeconds int }
	Tables                                           []string
	patterns                                         [][]string
	host                                             string
	headers                                          http.Header
}

func snowName(name string) (string, error) {
	if name == "" {
		return "", nil
	}
	p, e := qualified(name, "snowflake")
	if e != nil || len(p) != 1 {
		return "", invalid
	}
	return p[0], nil
}
func openSnowflake(c gpp.ConnectionConfig) (backend, error) {
	s := new(snowflake)
	if decode(c.Config, s) != nil || !snowAccount.MatchString(s.Account) || !snowUser.MatchString(s.User) {
		return nil, invalid
	}
	if m := s.Authentication.Method; m != "keyPair" && m != "token" {
		return nil, invalid
	}
	for _, part := range strings.Split(strings.ToLower(s.Account), ".") {
		switch part {
		case "privatelink", "snowflakecomputing", "global", "com", "cn", "app", "www":
			return nil, invalid
		}
	}
	s.host = strings.ReplaceAll(strings.ToLower(s.Account), "_", "-")
	if s.PrivateLink {
		s.host += ".privatelink"
	}
	s.host += ".snowflakecomputing.com"
	for _, field := range []*string{&s.Database, &s.Schema, &s.Warehouse, &s.Role} {
		v, e := snowName(*field)
		if e != nil {
			return nil, e
		}
		*field = v
	}
	if s.Schema != "" && s.Database == "" {
		return nil, invalid
	}
	for _, pattern := range s.Tables {
		parts := strings.Split(strings.TrimSpace(pattern), ".")
		if len(parts) != 3 {
			return nil, invalid
		}
		for _, part := range parts {
			if !snowGlob.MatchString(part) {
				return nil, invalid
			}
		}
		s.patterns = append(s.patterns, parts)
	}
	return s, nil
}
func (s *snowflake) sign(pemText string, lifetime time.Duration) (string, error) {
	const keyError = worker.PublicError("Use an unencrypted Snowflake RSA private key of at least 2048 bits.")
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return "", keyError
	}
	var key *rsa.PrivateKey
	if b, e := x509.ParsePKCS8PrivateKey(block.Bytes); e == nil {
		key, _ = b.(*rsa.PrivateKey)
	} else {
		key, _ = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	if key == nil || key.N.BitLen() < 2048 || key.Validate() != nil {
		return "", keyError
	}
	der, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if e != nil {
		return "", keyError
	}
	digest := sha256.Sum256(der)
	account, _, _ := strings.Cut(s.Account, ".")
	subject := strings.ToUpper(account + "." + s.User)
	issuer := subject + ".SHA256:" + base64.StdEncoding.EncodeToString(digest[:])
	encode := base64.RawURLEncoding.EncodeToString
	now := time.Now()
	header := encode(raw(obj{"alg": "RS256", "typ": "JWT"}))
	claims := encode(raw(obj{"iss": issuer, "sub": subject, "iat": now.Unix(), "exp": now.Add(lifetime).Unix()}))
	payload := header + "." + claims
	sum := sha256.Sum256([]byte(payload))
	sig, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if e != nil {
		return "", keyError
	}
	return payload + "." + encode(sig), nil
}
func (s *snowflake) auth(r *request) error {
	if s.headers != nil {
		return nil
	}
	kind := "PROGRAMMATIC_ACCESS_TOKEN"
	field := "/authentication/token"
	if s.Authentication.Method == "keyPair" {
		kind = "KEYPAIR_JWT"
		field = "/authentication/privateKey"
	}
	secret, e := r.secret(field)
	if e != nil {
		return e
	}
	token := strings.TrimSpace(secret)
	if s.Authentication.Method == "keyPair" {
		lifetime := 10 * time.Minute
		if deadline, ok := r.ctx.Deadline(); ok {
			lifetime = min(59*time.Minute, 5*time.Minute+max(0, time.Until(deadline)))
		}
		token, e = s.sign(secret, lifetime)
		if e != nil {
			return e
		}
		if r.session.Taint != nil && r.session.Taint(token) != nil {
			return failed
		}
	} else if len(token) > 8192 || !snowToken.MatchString(token) {
		return invalid
	}
	s.headers = jsonHeaders(token)
	s.headers.Set("X-Snowflake-Authorization-Token-Type", kind)
	return nil
}
func (s *snowflake) api(r *request, path string, body obj) (obj, int, error) {
	if e := s.auth(r); e != nil {
		return nil, 0, e
	}
	method, payload := "GET", ""
	if body != nil {
		method = "POST"
		payload = string(raw(body))
	}
	return r.send(r.ctx, method, "https://"+s.host+snowAPI+path, payload, s.headers)
}
func (s *snowflake) status(r *request, id string) (obj, error) {
	if !snowHandle.MatchString(id) {
		return nil, invalid
	}
	p, status, e := s.api(r, "/"+id, nil)
	if e != nil && status != 422 {
		return nil, e
	}
	if str(p["statementHandle"]) != id {
		return nil, malformed
	}
	switch status {
	case 200:
		return obj{"state": "SUCCEEDED"}, nil
	case 202:
		return obj{"state": "RUNNING"}, nil
	case 422:
		return obj{"state": "FAILED"}, nil
	}
	return nil, malformed
}
func (s *snowflake) cancel(r *request, id string) error {
	if !snowHandle.MatchString(id) {
		return invalid
	}
	_, _, e := s.api(r, "/"+id+"/cancel", obj{})
	return e
}

type snowStatement struct {
	text, database        string
	limit                 int
	bindings              []string
	write, track, catalog bool
}

func (s *snowflake) statement(r *request, q snowStatement) (obj, error) {
	timeout := s.Advanced.StatementTimeoutSeconds
	if timeout <= 0 || timeout > 3600 {
		timeout = 3600
	}
	if r.limits.StatementTimeoutMs > 0 {
		timeout = min(timeout, max(1, int(r.limits.StatementTimeoutMs/1000)))
	}
	if d, ok := r.ctx.Deadline(); ok {
		timeout = min(timeout, max(1, int(time.Until(d)/time.Second)))
	}
	params := obj{"MULTI_STATEMENT_COUNT": "1", "QUERY_TAG": string(raw(obj{"app": "GateRook", "tool": "snowflake_" + r.op}))}
	if q.limit > 0 {
		params["ROWS_PER_RESULTSET"] = strconv.Itoa(q.limit)
	}
	body := obj{"statement": q.text, "timeout": timeout, "parameters": params}
	database := q.database
	if database == "" {
		database = s.Database
	}
	if database != "" {
		body["database"] = database
	}
	if s.Schema != "" && !q.catalog {
		body["schema"] = s.Schema
	}
	if s.Warehouse != "" {
		body["warehouse"] = s.Warehouse
	}
	if s.Role != "" {
		body["role"] = s.Role
	}
	if len(q.bindings) > 0 {
		bindings := obj{}
		for i, v := range q.bindings {
			bindings[strconv.Itoa(i+1)] = obj{"type": "TEXT", "value": v}
		}
		body["bindings"] = bindings
	}
	p, status, e := s.api(r, "?requestId="+uuid.NewString(), body)
	id := str(p["statementHandle"])
	if e == nil && q.track && snowHandle.MatchString(id) {
		r.submitted(id)
	}
	for e == nil && status == 202 {
		if !snowHandle.MatchString(id) {
			return nil, malformed
		}
		if e = pause(r.ctx, 250*time.Millisecond); e != nil {
			break
		}
		p, status, e = s.api(r, "/"+id, nil)
		if status == 429 {
			status = 202
			e = nil
			continue
		}
		if e == nil && str(p["statementHandle"]) != id {
			return nil, malformed
		}
	}
	if e != nil {
		if q.write && status != 422 {
			return nil, worker.PublicError("Snowflake did not confirm this change. Check job status before retrying.")
		}
		if !q.write && id != "" && r.ctx.Err() != nil {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 2*time.Second)
			defer cancel()
			cleanup := *r
			cleanup.ctx = ctx
			_ = s.cancel(&cleanup, id)
		}
		return nil, e
	}
	if status != 200 || id != "" && !snowHandle.MatchString(id) {
		return nil, malformed
	}
	return p, nil
}
func (s *snowflake) fetch(r *request, p obj) fetchChunk {
	id := str(p["statementHandle"])
	count := max(1, len(array(object(p["resultSetMetaData"])["partitionInfo"])))
	return func(index int) (chunk, error) {
		data := p
		if index > 0 {
			if index >= count || !snowHandle.MatchString(id) {
				return chunk{}, invalidCursor
			}
			var e error
			data, _, e = s.api(r, fmt.Sprintf("/%s?partition=%d", id, index), nil)
			if e != nil {
				return chunk{}, e
			}
		}
		next := index + 1
		if next == count {
			next = -1
		}
		if array(data["data"]) == nil && object(p["resultSetMetaData"]) == nil {
			return chunk{}, malformed
		}
		return chunk{data: array(data["data"]), next: next}, nil
	}
}
func (s *snowflake) rows(r *request, q snowStatement, maxRows int) (obj, [][]any, error) {
	p, e := s.statement(r, q)
	if e != nil {
		return nil, nil, e
	}
	fetch := s.fetch(r, p)
	rows := [][]any{}
	for index := 0; index >= 0 && len(rows) < maxRows; {
		page, e := fetch(index)
		if e != nil {
			return nil, nil, e
		}
		for _, v := range page.data {
			if len(rows) == maxRows {
				break
			}
			rows = append(rows, array(v))
		}
		index = page.next
	}
	return p, rows, nil
}
