package kubernetes

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	yaml "sigs.k8s.io/yaml"
)

type obj = map[string]any

const denied = worker.PublicError("Kubernetes operation is outside the allowed scope.")
const invalid = worker.PublicError("Invalid Kubernetes configuration or arguments.")
const stale = worker.PublicError("The Kubernetes target or reviewed change has changed. Review it again.")

// exchange reports a request whose outcome is unknown: the API server may have
// applied a change it was sent.
const exchange = worker.PublicError("Kubernetes API exchange failed. Verify the target before retrying a change.")

// unreadable reports an accepted answer the worker cannot read. Only reads use GET:
// any other request is a change, dry run included, and the server may have applied
// it, so its outcome is unknown rather than the read's error.
func unreadable(method string, e error) error {
	if method != http.MethodGet {
		return exchange
	}
	return e
}

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
func hash(b []byte) string      { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func str(v any) string          { s, _ := v.(string); return s }
func items(v any) []any         { l, _ := v.([]any); return l }
func asObj(v any) obj           { o, _ := v.(obj); return o }
func at(v any, keys ...string) any {
	for _, k := range keys {
		v = asObj(v)[k]
	}
	return v
}
func text(v any, keys ...string) string { return str(at(v, keys...)) }
func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
func integer(v any, d int) int {
	f, ok := v.(float64)
	if !ok {
		return d
	}
	return int(f)
}

type config struct {
	Auth, Server, CACert, Namespace, KubeconfigPath, Context, TrustedExec, Proxy string
	InsecureSkipTLSVerify, AllowExecPlugin                                       bool
	RequestTimeoutMs                                                             int
	PinnedCluster                                                                struct{ ServerURL, CASHA256, Proxy string }
}
type cluster struct {
	config
	tlsConfig                *tls.Config
	client                   *http.Transport
	token, cert, key, folder string
	confirmation             *gpp.TestConfirmation
}

func load(c gpp.ConnectionConfig) (config, error) {
	cfg := config{Auth: "token", Namespace: "default", KubeconfigPath: "~/.kube/config", RequestTimeoutMs: 10000}
	if json.Unmarshal(c.Config, &cfg) != nil || !label(cfg.Namespace) || !slices.Contains([]string{"token", "kubeconfig", "kubeconfig-file"}, cfg.Auth) || cfg.Auth == "token" && !validServer(cfg.Server) || cfg.Auth == "kubeconfig-file" && cfg.Context == "" || c.Env == gpp.EnvProd && cfg.InsecureSkipTLSVerify {
		return cfg, invalid
	}
	return cfg, nil
}
func validServer(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && !strings.ContainsAny(u.Path, "%\\") && !strings.Contains(u.Path, "..")
}

// orRefusal keeps a refused local path, whose message says what to choose
// instead, and replaces any other error with fallback.
func orRefusal(e, fallback error) error {
	if errors.Is(e, localpath.ErrRefused) {
		return worker.PathRefusal(e)
	}
	return fallback
}

// readFile reads the kubeconfig or a file it names. A network path, or a
// link that leads to one, is refused before any access to it, and only a
// regular file is opened, so a FIFO or a device cannot hold the worker. The
// sensitive roots do not apply: a kubeconfig lives in ~/.kube.
func readFile(name string) (string, error) {
	real, e := localpath.Resolve(name, localpath.FollowLocalLinks)
	if e != nil {
		return "", orRefusal(e, invalid)
	}
	before, e := os.Lstat(real)
	if e != nil || !before.Mode().IsRegular() {
		return "", invalid
	}
	f, e := os.Open(real)
	if e != nil {
		return "", invalid
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return "", invalid
	}
	b, e := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	if e != nil || len(b) > 2<<20 {
		return "", invalid
	}
	return string(b), nil
}
func kubeconfig(cfg config, s worker.Session, ctx context.Context) (obj, string, error) {
	var payload, folder string
	var e error
	if cfg.Auth == "kubeconfig-file" {
		path, err := worker.CheckPath(cfg.KubeconfigPath, s.UserHome)
		if err != nil {
			return nil, "", err
		}
		payload, e = readFile(path)
		folder = filepath.Dir(path)
	} else {
		payload, e = s.Secret(ctx, "/kubeconfig")
	}
	var root obj
	if e != nil {
		return nil, "", orRefusal(e, invalid)
	}
	if len(payload) > 2<<20 || yaml.UnmarshalStrict([]byte(payload), &root) != nil {
		return nil, "", invalid
	}
	return root, folder, nil
}
func named(o obj, key, name string) obj {
	for _, n := range items(o[key+"s"]) {
		if text(n, "name") == name {
			return asObj(at(n, key))
		}
	}
	return nil
}
func (c *cluster) field(m obj, key string) (string, error) {
	if v := text(m, key+"-data"); v != "" {
		b, e := base64.StdEncoding.DecodeString(v)
		return string(b), e
	}
	file := text(m, key)
	if file == "" {
		return "", nil
	}
	if c.folder == "" {
		return "", denied
	}
	if !filepath.IsAbs(file) {
		file = filepath.Join(c.folder, file)
	}
	return readFile(file)
}
func (c *cluster) resolve(ctx context.Context, s worker.Session, env gpp.Env) error {
	if c.Auth == "token" {
		// A proxy sees the token unless TLS is verified.
		if c.InsecureSkipTLSVerify && c.Proxy != "" {
			return invalid
		}
		tok, e := s.Secret(ctx, "/token")
		if e != nil || tok == "" {
			return invalid
		}
		c.token = tok
		return nil
	}
	data, folder, e := kubeconfig(c.config, s, ctx)
	if e != nil {
		return e
	}
	c.folder = folder
	cx := named(data, "context", or(c.Context, text(data, "current-context")))
	cl := named(data, "cluster", text(cx, "cluster"))
	user := named(data, "user", text(cx, "user"))
	c.Server = text(cl, "server")
	if cx == nil || user == nil || !validServer(c.Server) {
		return invalid
	}
	// The kubeconfig alone decides whom the cluster's certificate must come from. The
	// connection's own CA and skip-verification settings apply to token sign-in only, so
	// a changed configuration cannot send the kubeconfig's credentials elsewhere.
	c.InsecureSkipTLSVerify = cl["insecure-skip-tls-verify"] == true
	if c.InsecureSkipTLSVerify && env == gpp.EnvProd {
		return denied
	}
	ca, e := c.field(cl, "certificate-authority")
	if e != nil {
		return orRefusal(e, invalid)
	}
	c.CACert = ca
	// A proxy sees the traffic unless TLS is verified.
	if c.InsecureSkipTLSVerify && c.Proxy != "" {
		return invalid
	}
	fingerprint := ""
	if ca != "" {
		fingerprint = hash([]byte(strings.TrimSpace(ca)))
	}
	if c.Auth == "kubeconfig-file" && (c.PinnedCluster.ServerURL != c.Server || c.PinnedCluster.CASHA256 != fingerprint || c.PinnedCluster.Proxy != c.Proxy) {
		data := obj{"file": c.KubeconfigPath, "context": c.Context, "server": c.Server, "caSha256": fingerprint}
		pin := obj{"serverUrl": c.Server, "caSha256": fingerprint}
		text := "Confirm the API server and CA of this kubeconfig context."
		if c.Proxy != "" {
			data["proxy"], pin["proxy"] = c.Proxy, c.Proxy
			text = "Confirm the API server and CA of this kubeconfig context, and the proxy GRAI reaches it through."
		}
		c.confirmation = &gpp.TestConfirmation{Kind: "kubeconfig-cluster", Text: text, Data: raw(data), ConfigPatch: raw(obj{"pinnedCluster": pin})}
		return denied
	}
	if cmd := asObj(user["exec"]); cmd != nil {
		return c.credential(ctx, s, cmd)
	}
	c.token = text(user, "token")
	if c.token == "" {
		c.token, e = c.field(user, "tokenFile")
		if e != nil {
			return orRefusal(e, invalid)
		}
	}
	c.cert, e = c.field(user, "client-certificate")
	if e != nil {
		return orRefusal(e, invalid)
	}
	c.key, e = c.field(user, "client-key")
	if e != nil {
		return orRefusal(e, invalid)
	}
	if c.token == "" && c.cert == "" {
		return invalid
	}
	return nil
}

// Do not promote bytes.Buffer.ReadFrom. The exec package streams output via io.Copy.
type limitedWriter struct{ buf bytes.Buffer }

func (w *limitedWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > 1<<20 {
		return 0, invalid
	}
	return w.buf.Write(p)
}
func (c *cluster) credential(ctx context.Context, s worker.Session, spec obj) error {
	version := text(spec, "apiVersion")
	if version != "client.authentication.k8s.io/v1" && version != "client.authentication.k8s.io/v1beta1" {
		return invalid
	}
	path := text(spec, "command")
	if path == "" {
		return invalid
	}
	if !filepath.IsAbs(path) {
		if strings.ContainsAny(path, "/\\") {
			if c.folder == "" {
				return denied
			}
			path = filepath.Join(c.folder, path)
		} else {
			p, e := exec.LookPath(path)
			if e != nil {
				return invalid
			}
			path = p
		}
	}
	if !filepath.IsAbs(path) {
		return invalid
	}
	// A program on a network share is refused before the person is asked to
	// trust it.
	if e := localpath.CheckLocal(path); e != nil {
		return worker.PathRefusal(e)
	}
	args := []string{}
	env := map[string]string{}
	keys := []string{}
	for _, v := range items(spec["args"]) {
		args = append(args, str(v))
	}
	for _, v := range items(spec["env"]) {
		name := text(v, "name")
		if !regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*$").MatchString(name) {
			return invalid
		}
		env[name] = text(v, "value")
		keys = append(keys, name)
	}
	slices.Sort(keys)
	signature := hash(raw(struct {
		Version string            `json:"apiVersion"`
		Command string            `json:"command"`
		Args    []string          `json:"args"`
		Env     map[string]string `json:"env"`
	}{version, path, args, env}))
	if !c.AllowExecPlugin || signature != c.TrustedExec {
		c.confirmation = &gpp.TestConfirmation{Kind: "exec-plugin", Text: "Confirm the kubeconfig credential program before running it.", Data: raw(obj{"command": path, "args": args, "env": keys, "fingerprint": signature}), ConfigPatch: raw(obj{"trustedExec": signature, "allowExecPlugin": true})}
		return denied
	}
	// The trusted path runs only if it leads to a file on this computer, and
	// the file it leads to now is the one that runs.
	real, e := localpath.Resolve(path, localpath.FollowLocalLinks)
	if errors.Is(e, fs.ErrNotExist) {
		// Windows finds the program "kubelogin" as kubelogin.exe.
		if found, err := exec.LookPath(path); err == nil && found != path {
			real, e = localpath.Resolve(found, localpath.FollowLocalLinks)
		}
	}
	if e != nil {
		return orRefusal(e, denied)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, real, args...)
	command.Args[0] = path
	command.Dir = or(c.folder, s.UserHome)
	command.Env = []string{"HOME=" + s.UserHome, "PATH=" + os.Getenv("PATH")}
	for _, k := range keys {
		command.Env = append(command.Env, k+"="+env[k])
	}
	info := obj{"interactive": false}
	if spec["provideClusterInfo"] == true {
		info["cluster"] = obj{"server": c.Server, "certificate-authority-data": base64.StdEncoding.EncodeToString([]byte(c.CACert))}
	}
	command.Env = append(command.Env, "KUBERNETES_EXEC_INFO="+string(raw(obj{"kind": "ExecCredential", "apiVersion": version, "spec": info})))
	var output limitedWriter
	command.Stdout = &output
	command.WaitDelay = 2 * time.Second
	var response obj
	if command.Run() != nil || json.Unmarshal(output.buf.Bytes(), &response) != nil || text(response, "apiVersion") != version || text(response, "kind") != "ExecCredential" {
		return denied
	}
	c.token = text(response, "status", "token")
	c.cert = text(response, "status", "clientCertificateData")
	c.key = text(response, "status", "clientKeyData")
	if c.token == "" && c.cert == "" {
		return denied
	}
	return nil
}
func connect(ctx context.Context, s worker.Session, cfg gpp.ConnectionConfig, grant gpp.EgressGrant) (*cluster, error) {
	settings, e := load(cfg)
	if e != nil {
		return nil, e
	}
	c := &cluster{config: settings}
	if e = c.resolve(ctx, s, cfg.Env); e != nil {
		return c, e
	}
	c.token = strings.TrimSpace(c.token)
	for _, v := range []string{c.token, c.key} {
		if v != "" && s.Taint != nil && s.Taint(v) != nil {
			return nil, denied
		}
	}
	c.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: c.InsecureSkipTLSVerify}
	if c.CACert != "" {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(c.CACert)) {
			return nil, invalid
		}
		c.tlsConfig.RootCAs = roots
	}
	if c.cert != "" || c.key != "" {
		pair, e := tls.X509KeyPair([]byte(c.cert), []byte(c.key))
		if e != nil {
			return nil, invalid
		}
		c.tlsConfig.Certificates = []tls.Certificate{pair}
	}
	timeout := time.Duration(max(1000, min(60000, c.RequestTimeoutMs))) * time.Millisecond
	dial := s.Dial
	// An inline kubeconfig is a core-owned secret. Its selected cluster is
	// resolved only here, never from tool arguments. Preserve address limits.
	if c.Auth == "kubeconfig" {
		u, _ := url.Parse(c.Server)
		addr := net.JoinHostPort(u.Hostname(), or(u.Port(), "443"))
		grant.Hosts = append(grant.Hosts, u.Hostname())
		grant.TCP = append(grant.TCP, addr)
		dial = func(ctx context.Context, address string) (net.Conn, error) { return worker.Dial(ctx, address, grant) }
	}
	c.client = &http.Transport{TLSClientConfig: c.tlsConfig, DisableKeepAlives: true, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout, MaxResponseHeaderBytes: 1 << 20, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return dial(ctx, address)
	}}
	if c.Proxy != "" {
		u, e := url.Parse(c.Proxy)
		if e != nil || u.Scheme != "http" || u.User != nil || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
			return nil, invalid
		}
		c.client.Proxy = http.ProxyURL(u)
	}
	return c, nil
}
func (c *cluster) send(ctx context.Context, method, path string, q url.Values, body obj, format string) ([]byte, int, error) {
	var data []byte
	if body != nil {
		data = raw(body)
	}
	r, e := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.Server, "/")+"/"+path, bytes.NewReader(data))
	if e != nil {
		return nil, 0, invalid
	}
	r.URL.RawQuery = q.Encode()
	if c.token != "" {
		r.Header.Set("Authorization", "Bearer "+c.token)
	}
	if body != nil {
		r.Header.Set("Content-Type", or(format, "application/json"))
	}
	res, e := c.client.RoundTrip(r)
	if e != nil {
		return nil, 0, exchange
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, (8<<20)+1))
	if e != nil || len(b) > 8<<20 {
		if res.StatusCode/100 == 2 {
			return nil, res.StatusCode, unreadable(method, invalid)
		}
		return nil, 0, invalid
	}
	if res.StatusCode/100 != 2 {
		return nil, res.StatusCode, worker.PublicError(fmt.Sprintf("Kubernetes API returned HTTP %d.", res.StatusCode))
	}
	return b, res.StatusCode, nil
}
func (c *cluster) call(ctx context.Context, method, path string, q url.Values, body obj, format string) (obj, int, error) {
	data, status, e := c.send(ctx, method, path, q, body, format)
	if e != nil {
		return nil, status, e
	}
	if e := jsonbudget.Check(data); e != nil {
		return nil, status, unreadable(method, e)
	}
	var o obj
	if json.Unmarshal(data, &o) != nil || o == nil {
		return nil, status, unreadable(method, invalid)
	}
	return o, status, nil
}
func (c *cluster) get(ctx context.Context, path string, q url.Values) (obj, error) {
	v, _, e := c.call(ctx, "GET", path, q, nil, "")
	return v, e
}
