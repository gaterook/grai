package kubernetes

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	"github.com/gaterook/grai/internal/workertest"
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

func TestCredentialOutputLimit(t *testing.T) {
	var out limitedWriter
	// Hide WriterTo to exercise the same destination-side copy as an exec pipe.
	src := struct{ io.Reader }{strings.NewReader(strings.Repeat("x", 1<<20+1))}
	if _, err := io.Copy(&out, src); err != invalid || out.buf.Len() > 1<<20 {
		t.Fatalf("unbounded credential output: %v %d", err, out.buf.Len())
	}
}
