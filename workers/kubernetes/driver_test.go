package kubernetes

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
	"github.com/gaterook/grai/workers/internal/jsonbudget"
	"github.com/gorilla/websocket"
)

func TestKubernetesWorker(t *testing.T) {
	var writes, rev atomic.Int32
	current := func(name string) obj {
		return obj{"namespace": "team", "name": name, "resourceVersion": string(rune('1' + rev.Load())), "uid": "unique"}
	}
	container := obj{"name": "app", "image": "test:1"}
	template := obj{"spec": obj{"containers": []any{container}}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer local-test" {
			t.Error("missing credentials")
			w.WriteHeader(403)
			return
		}
		path := r.URL.Path
		write := func(o obj) { w.Write(raw(o)) }
		if strings.HasSuffix(path, "/exec") {
			if r.URL.Query().Get("command") != "echo" {
				t.Error("wrong command")
			}
			up := websocket.Upgrader{Subprotocols: []string{"v5.channel.k8s.io"}}
			ws, e := up.Upgrade(w, r, nil)
			if e != nil {
				t.Error(e)
				return
			}
			defer ws.Close()
			writes.Add(1)
			ws.WriteMessage(websocket.BinaryMessage, append([]byte{1}, "hello\n"...))
			ws.WriteMessage(websocket.BinaryMessage, append([]byte{3}, raw(obj{"status": "Success"})...))
			return
		}
		if r.Method != "GET" {
			var o obj
			if json.NewDecoder(r.Body).Decode(&o) != nil {
				t.Error("no body")
			}
			if r.Method == "DELETE" && text(o, "preconditions", "uid") != "unique" {
				t.Error("missing delete precondition")
			}
			if r.Method == "PATCH" && text(o, "metadata", "uid") != "unique" {
				t.Error("missing patch precondition")
			}
			if r.URL.Query().Get("dryRun") != "All" {
				writes.Add(1)
			}
			write(o)
			return
		}
		switch {
		case path == "/version":
			write(obj{"gitVersion": "v1.35.0"})
		case path == "/apis":
			write(obj{"groups": []any{}})
		case path == "/api/v1":
			write(obj{"groupVersion": "v1", "resources": []any{obj{"name": "pods", "kind": "Pod", "namespaced": true}}})
		case strings.HasPrefix(path, "/openapi/v3/"):
			write(obj{"components": obj{"schemas": obj{"Pod": obj{"x-kubernetes-group-version-kind": []obj{{"group": "", "kind": "Pod", "version": "v1"}}, "properties": obj{"spec": obj{"type": "object"}}}}}})
		case strings.Contains(path, "/metrics.k8s.io/"):
			write(obj{"items": []obj{{"metadata": current("app"), "containers": []obj{{"name": "app", "usage": obj{"cpu": "20m", "memory": "2Mi"}}}}}})
		case strings.HasSuffix(path, "/pods/app/log"):
			w.Write([]byte("first\nsecond\n"))
		case strings.HasSuffix(path, "/pods/app"):
			write(obj{"metadata": current("app"), "kind": "Pod", "spec": template["spec"], "status": obj{"phase": "Running", "containerStatuses": []obj{{"name": "app", "state": obj{"running": obj{}}, "containerID": "test:1"}}}})
		case strings.HasSuffix(path, "/pods"):
			if !strings.Contains(path, "/namespaces/team/") {
				t.Errorf("crossed namespace %s", path)
			}
			write(obj{"items": []obj{{"metadata": current("app")}}})
		case strings.HasSuffix(path, "/deployments/app/scale"):
			write(obj{"metadata": current("app"), "spec": obj{"replicas": 1}})
		case strings.HasSuffix(path, "/deployments/app"):
			m := current("app")
			m["annotations"] = obj{"deployment.kubernetes.io/revision": "2"}
			write(obj{"metadata": m, "spec": obj{"template": template}})
		case strings.HasSuffix(path, "/replicasets"):
			rows := []obj{}
			for _, n := range []string{"1", "2"} {
				m := current("rev-" + n)
				m["annotations"] = obj{"deployment.kubernetes.io/revision": n}
				m["ownerReferences"] = []obj{{"uid": "unique", "controller": true}}
				rows = append(rows, obj{"metadata": m, "spec": obj{"template": template}})
			}
			write(obj{"items": rows})
		case strings.HasSuffix(path, "/cronjobs/backup"):
			write(obj{"metadata": current("backup"), "spec": obj{"jobTemplate": obj{"spec": obj{"template": template}}}})
		case strings.HasSuffix(path, "/jobs/new"), strings.HasSuffix(path, "/configmaps/new"):
			w.WriteHeader(404)
		case strings.HasSuffix(path, "/configmaps/data"):
			write(obj{"metadata": current("data"), "data": obj{"x": "old"}})
		default:
			t.Errorf("unexpected route %s", path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	g := gpp.EgressGrant{Hosts: []string{u.Hostname()}, TCP: []string{u.Host}, AllowPrivate: []string{"127.0.0.1/32"}}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	cfg := gpp.ConnectionConfig{ID: "test", Name: "cluster", Type: "kubernetes", Version: 1, Env: gpp.EnvDev, Config: raw(obj{"namespace": "team", "server": server.URL, "caCert": string(ca)})}
	s := worker.Session{Secret: func(context.Context, string) (string, error) { return "local-test", nil }, Dial: func(ctx context.Context, address string) (net.Conn, error) { return worker.Dial(ctx, address, g) }}
	d := workertest.Track(Drivers())[cfg.Type]
	pol := gpp.PolicyView{Section: raw(obj{"namespaces": []string{"team"}, "denyPrivileged": true})}
	if r := d.Test(t.Context(), s, gpp.TestParams{Connection: cfg, Egress: g}); !r.OK || r.MetadataUpdate == nil {
		t.Fatal(r.Error)
	}
	cases := map[string]obj{
		"k8s_get": {"kind": "pods", "allNamespaces": true}, "k8s_logs": {"pod": "app"}, "k8s_top": {"kind": "pods"}, "k8s_api_resources": {"kind": "Pod"}, "k8s_rollout_history": {"kind": "deploy", "name": "app"},
		"k8s_exec": {"pod": "app", "command": []string{"echo", "hello"}}, "k8s_rollout_restart": {"kind": "deployment", "name": "app"}, "k8s_rollout_undo": {"kind": "deploy", "name": "app", "toRevision": 1},
		"k8s_scale": {"kind": "deploy", "name": "app", "replicas": 2}, "k8s_job_from_cronjob": {"cronJob": "backup", "name": "new"}, "k8s_delete": {"kind": "cm", "name": "data"},
		"k8s_apply": {"manifest": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: new\ndata:\n  x: hello\n"}, "k8s_patch": {"kind": "cm", "name": "data", "patch": obj{"data": obj{"x": "new"}}},
	}
	expected := map[string]string{
		"k8s_get": `"name":"app"`, "k8s_logs": `"lines":2`, "k8s_top": `"memoryBytes":2097152`, "k8s_api_resources": `"name":"spec"`, "k8s_rollout_history": `"current":2`,
		"k8s_exec": `"stdoutBytes":6`, "k8s_rollout_restart": `/deployments/app"`, "k8s_rollout_undo": `/deployments/app"`,
		"k8s_scale": `"replicas":2`, "k8s_job_from_cronjob": `/team/jobs"`, "k8s_delete": `"method":"DELETE"`, "k8s_apply": `/team/configmaps"`, "k8s_patch": `/team/configmaps/data"`,
	}
	for _, tool := range d.Tools {
		t.Run(tool, func(t *testing.T) {
			call := gpp.ToolCall{Tool: tool, Arguments: raw(cases[tool])}
			cl := d.Classify(gpp.ClassifyParams{Call: call, Connection: cfg, Policy: pol})
			if cl.Kind == gpp.ClassificationDeny {
				t.Fatal(cl)
			}
			x := gpp.ExecuteParams{Tool: tool, Arguments: call.Arguments, Connection: cfg, Egress: g, Policy: pol}
			before := writes.Load()
			if cl.Kind == gpp.ClassificationMutation {
				if _, e := d.Execute(t.Context(), s, x); e == nil {
					t.Fatal("unreviewed mutation")
				}
				action, e := d.Prepare(t.Context(), s, gpp.PrepareParams{Connection: cfg, Call: call, Policy: pol, Egress: g})
				if e != nil || action.Outcome != gpp.PreparedApproval {
					t.Fatal(e, action)
				}
				x.Approved = true
				x.ApprovalID = "human"
				x.ApprovedPayload = action.Preview.Payload
				x.PreparedState = action.PreparedState
				if tool == "k8s_patch" {
					rev.Add(1)
					if _, e := d.Execute(t.Context(), s, x); e == nil {
						t.Fatal("stale update allowed")
					}
					rev.Add(-1)
				}
			}
			if writes.Load() != before {
				t.Fatal("write while preparing")
			}
			out, e := d.Execute(t.Context(), s, x)
			if e != nil || out.IsError || len(out.StructuredContent) == 0 {
				t.Fatal(e, string(out.StructuredContent))
			}
			if x.Approved && writes.Load() != before+1 {
				t.Fatal("expected a single write")
			}
			if expected[tool] == "" || !strings.Contains(string(out.StructuredContent), expected[tool]) {
				t.Fatal(string(out.StructuredContent))
			}
		})
	}
	if writes.Load() != 8 {
		t.Fatal(writes.Load())
	}
	for tool, args := range map[string]obj{"k8s_get": {"kind": "secrets"}, "k8s_scale": {"kind": "deployment", "name": "app", "replicas": 3, "namespace": "another"}, "k8s_patch": {"kind": "pods", "name": "app", "patch": obj{"metadata": obj{"uid": "bad"}}}, "k8s_delete": {"kind": "namespaces", "name": "team"}, "k8s_apply": {"manifest": "apiVersion: v1\nkind: Pod\nmetadata: {name: pod}\nspec: {hostNetwork: true}"}} {
		if d.Classify(gpp.ClassifyParams{Connection: cfg, Policy: pol, Call: gpp.ToolCall{Tool: tool, Arguments: raw(args)}}).Kind != gpp.ClassificationDeny {
			t.Fatal(tool)
		}
	}
}
func TestFileClusterMustBeConfirmed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	err := os.WriteFile(path, []byte("contexts:\n- name: local\n  context: {cluster: dev, user: local}\nclusters:\n- name: dev\n  cluster: {server: 'https://k.example.test'}\nusers:\n- name: local\n  user: {token: sample}\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	cfg := gpp.ConnectionConfig{Type: "kubernetes", Config: raw(obj{"auth": "kubeconfig-file", "kubeconfigPath": path, "context": "local"})}
	r := test(t.Context(), worker.Session{}, gpp.TestParams{Connection: cfg})
	if r.NeedsConfirmation == nil || r.NeedsConfirmation.Kind != "kubeconfig-cluster" {
		t.Fatal(r)
	}
}

// The kubeconfig alone decides whom a cluster certificate must come from: a CA or a
// skip-verification flag in the connection settings must not redirect the kubeconfig's
// credentials, and the trusted cluster of a kubeconfig file also covers the proxy.
func TestKubeconfigDecidesClusterTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sample" {
			t.Error("missing kubeconfig credentials")
		}
		if r.URL.Path == "/version" {
			_, _ = w.Write([]byte(`{"gitVersion":"v1.31.0"}`))
			return
		}
		w.WriteHeader(404)
	}))
	defer server.Close()
	realCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	// Every httptest server shares one certificate, so make a CA of our own.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "another CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	otherCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kubeconfig := func(cluster string) string {
		return "current-context: local\ncontexts:\n- name: local\n  context: {cluster: dev, user: local}\nclusters:\n- name: dev\n  cluster: " + cluster +
			"\nusers:\n- name: local\n  user: {token: sample}\n"
	}
	withCA := kubeconfig(`{server: '` + server.URL + `', certificate-authority-data: '` + base64.StdEncoding.EncodeToString(realCA) + `'}`)
	grant := gpp.EgressGrant{AllowPrivate: []string{"127.0.0.1/32"}}

	// A pasted kubeconfig: the connection's CA and skip-verification settings are ignored,
	// so the test reaches the real cluster with the kubeconfig's CA.
	inline := gpp.ConnectionConfig{Type: "kubernetes", Env: gpp.EnvDev, Config: raw(obj{"auth": "kubeconfig", "caCert": string(otherCA), "insecureSkipTlsVerify": true})}
	s := worker.Session{Secret: func(context.Context, string) (string, error) { return withCA, nil }}
	if r := test(t.Context(), s, gpp.TestParams{Connection: inline, Egress: grant}); !r.OK {
		t.Fatalf("expected the kubeconfig's CA to be used, got %+v", r.Error)
	}

	// A kubeconfig file: the trusted cluster records the kubeconfig's CA, not the
	// connection's, and the proxy.
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(withCA), 0600); err != nil {
		t.Fatal(err)
	}
	if hash([]byte(strings.TrimSpace(string(otherCA)))) == hash([]byte(strings.TrimSpace(string(realCA)))) {
		t.Fatal("the two CAs must differ")
	}
	fileCfg := obj{"auth": "kubeconfig-file", "kubeconfigPath": path, "context": "local", "caCert": string(otherCA), "proxy": "http://proxy.example.test:3128"}
	r := test(t.Context(), worker.Session{}, gpp.TestParams{Connection: gpp.ConnectionConfig{Type: "kubernetes", Config: raw(fileCfg)}})
	if r.NeedsConfirmation == nil || r.NeedsConfirmation.Kind != "kubeconfig-cluster" {
		t.Fatalf("expected a cluster confirmation, got %+v", r)
	}
	var patch struct {
		PinnedCluster struct{ ServerURL, CASHA256, Proxy string }
	}
	if err := json.Unmarshal(r.NeedsConfirmation.ConfigPatch, &patch); err != nil {
		t.Fatal(err)
	}
	if patch.PinnedCluster.CASHA256 != hash([]byte(strings.TrimSpace(string(realCA)))) || patch.PinnedCluster.Proxy != "http://proxy.example.test:3128" || patch.PinnedCluster.ServerURL != server.URL {
		t.Fatalf("expected the pin to cover the kubeconfig's CA and the proxy, got %+v", patch.PinnedCluster)
	}
	if !strings.Contains(string(r.NeedsConfirmation.Data), "proxy.example.test") {
		t.Fatalf("expected the confirmation to show the proxy, got %s", r.NeedsConfirmation.Data)
	}
	// A pin made without the proxy no longer matches once a proxy is set.
	fileCfg["pinnedCluster"] = obj{"serverUrl": server.URL, "caSha256": patch.PinnedCluster.CASHA256}
	r = test(t.Context(), worker.Session{}, gpp.TestParams{Connection: gpp.ConnectionConfig{Type: "kubernetes", Config: raw(fileCfg)}})
	if r.NeedsConfirmation == nil {
		t.Fatalf("expected a changed proxy to need confirmation again, got %+v", r)
	}

	// A token is never sent through a proxy without TLS verification.
	tokenThroughProxy := gpp.ConnectionConfig{Type: "kubernetes", Env: gpp.EnvDev, Config: raw(obj{"auth": "token", "server": server.URL, "insecureSkipTlsVerify": true, "proxy": "http://proxy.example.test:3128"})}
	asked := false
	tokenSession := worker.Session{Secret: func(context.Context, string) (string, error) { asked = true; return "sample", nil }}
	if r := test(t.Context(), tokenSession, gpp.TestParams{Connection: tokenThroughProxy, Egress: grant}); r.OK || asked {
		t.Fatalf("expected a token with a proxy and no TLS verification to be refused before reading it, got %+v", r)
	}

	// A kubeconfig that skips verification cannot be used through a proxy.
	insecure := kubeconfig(`{server: '` + server.URL + `', insecure-skip-tls-verify: true}`)
	s = worker.Session{Secret: func(context.Context, string) (string, error) { return insecure, nil }}
	proxied := gpp.ConnectionConfig{Type: "kubernetes", Env: gpp.EnvDev, Config: raw(obj{"auth": "kubeconfig", "proxy": "http://proxy.example.test:3128"})}
	if r := test(t.Context(), s, gpp.TestParams{Connection: proxied, Egress: grant}); r.OK || r.NeedsConfirmation != nil {
		t.Fatalf("expected a proxy without TLS verification to be refused, got %+v", r)
	}
}

func TestCredentialOutputLimit(t *testing.T) {
	var out limitedWriter
	// Hide WriterTo to exercise the same destination-side copy as an exec pipe.
	src := struct{ io.Reader }{strings.NewReader(strings.Repeat("x", 1<<20+1))}
	if _, err := io.Copy(&out, src); err != invalid || out.buf.Len() > 1<<20 {
		t.Fatalf("unbounded credential output: %v %d", err, out.buf.Len())
	}
}

// A compressed answer that inflates within the read cap but past the JSON
// budget is refused with the budget's message. The answer to a change that the
// budget refuses, dry run or real, leaves the outcome unknown.
func TestClusterRefusesInflatedVersion(t *testing.T) {
	var bomb bytes.Buffer
	z := gzip.NewWriter(&bomb)
	io.WriteString(z, `{"gitVersion":"v1.35.0","pad":[{"a":0}`)
	for range 800000 {
		io.WriteString(z, `,{"a":0}`)
	}
	io.WriteString(z, `]}`)
	z.Close()
	deep := strings.Repeat("[", 600) + strings.Repeat("]", 600)
	var refuse atomic.Value
	refuse.Store("")
	var writes atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dry := r.URL.Query().Get("dryRun") == "All"
		switch {
		case r.URL.Path == "/version":
			if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				t.Error("the answer would not be compressed")
			}
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(bomb.Bytes())
		case r.Method == "PATCH":
			if !dry {
				writes.Add(1)
			}
			if mode := refuse.Load(); mode == "dry" && dry || mode == "real" && !dry {
				io.WriteString(w, `{"metadata":{},"x":`+deep+`}`)
				return
			}
			switch refuse.Load() {
			case "large":
				if !dry {
					w.Write(bytes.Repeat([]byte(" "), 8<<20+1))
					return
				}
			case "garbled":
				if !dry {
					io.WriteString(w, `{"metadata":`)
					return
				}
			case "cut":
				if !dry {
					w.Header().Set("Content-Length", "100")
					io.WriteString(w, `{"metadata":{}`)
					return
				}
			}
			var o obj
			json.NewDecoder(r.Body).Decode(&o)
			w.Write(raw(o))
		case strings.HasSuffix(r.URL.Path, "/configmaps/data"):
			w.Write(raw(obj{"metadata": obj{"namespace": "team", "name": "data", "resourceVersion": "1", "uid": "unique"}, "data": obj{"x": "old"}}))
		default:
			t.Errorf("unexpected route %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	g := gpp.EgressGrant{Hosts: []string{u.Hostname()}, TCP: []string{u.Host}, AllowPrivate: []string{"127.0.0.1/32"}}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	cfg := gpp.ConnectionConfig{ID: "test", Name: "cluster", Type: "kubernetes", Version: 1, Env: gpp.EnvDev, Config: raw(obj{"namespace": "team", "server": server.URL, "caCert": string(ca)})}
	s := worker.Session{Secret: func(context.Context, string) (string, error) { return "local-test", nil }, Dial: func(ctx context.Context, address string) (net.Conn, error) { return worker.Dial(ctx, address, g) }}
	d := workertest.Track(Drivers())[cfg.Type]
	if r := d.Test(t.Context(), s, gpp.TestParams{Connection: cfg, Egress: g}); r.OK || r.Error == nil || r.Error.Message != string(jsonbudget.ErrTooLarge) {
		t.Fatal(r.Error)
	}
	pol := gpp.PolicyView{Section: raw(obj{"namespaces": []string{"team"}})}
	call := gpp.ToolCall{Tool: "k8s_patch", Arguments: raw(obj{"kind": "cm", "name": "data", "patch": obj{"data": obj{"x": "new"}}})}
	prepare := gpp.PrepareParams{Connection: cfg, Call: call, Policy: pol, Egress: g}
	refuse.Store("dry")
	if _, e := d.Prepare(t.Context(), s, prepare); e != exchange {
		t.Fatal(e)
	}
	refuse.Store("")
	action, e := d.Prepare(t.Context(), s, prepare)
	if e != nil || action.Outcome != gpp.PreparedApproval {
		t.Fatal(e, action)
	}
	x := gpp.ExecuteParams{Tool: call.Tool, Arguments: call.Arguments, Connection: cfg, Egress: g, Policy: pol, Approved: true, ApprovalID: "human", ApprovedPayload: action.Preview.Payload, PreparedState: action.PreparedState}
	refuse.Store("real")
	if _, e := d.Execute(t.Context(), s, x); e != exchange || writes.Load() != 1 {
		t.Fatal(e, writes.Load())
	}
	// An answer to an applied change that is too large, not JSON or cut short leaves the
	// outcome unknown too: the change is not reported as invalid arguments.
	for i, mode := range []string{"large", "garbled", "cut"} {
		refuse.Store(mode)
		if _, e := d.Execute(t.Context(), s, x); e != exchange || writes.Load() != int32(i+2) {
			t.Fatal(mode, e, writes.Load())
		}
	}
}
