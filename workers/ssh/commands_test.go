package ssh

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/workertest"
	crypto "golang.org/x/crypto/ssh"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestShellOperations(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var actions atomic.Int32
	var recreated atomic.Bool
	f := server(t, func(command string, ch crypto.Channel) uint32 {
		if value, ok := probed(command); ok {
			fmt.Fprintln(ch, value) // a POSIX login shell
			return 0
		}
		if command != "docker system dial-stdio" {
			fmt.Fprintln(ch, "stdout PRIVATE")
			fmt.Fprintln(ch.Stderr(), "stderr PRIVATE")
			return 0
		}
		req, e := http.ReadRequest(bufio.NewReader(ch))
		if e != nil {
			return 1
		}
		id := strings.Repeat("a", 64)
		if recreated.Load() {
			id = strings.Repeat("b", 64)
		}
		data := obj{"Id": id, "Name": "/test", "Names": []string{"/test"}, "Config": obj{"Env": []string{"SECRET=forbidden"}, "Cmd": []string{"--password", "forbidden"}, "Labels": obj{"token": "forbidden"}, "Tty": false}, "State": obj{"Running": true}}
		status := 200
		var b []byte
		switch req.URL.Path {
		case "/containers/json":
			b = raw([]obj{data})
		case "/containers/test/json":
			b = raw(data)
		case "/containers/" + id + "/logs":
			val := []byte("line PRIVATE\n")
			b = make([]byte, 8)
			b[0] = 1
			binary.BigEndian.PutUint32(b[4:], uint32(len(val)))
			b = append(b, val...)
		case "/containers/" + id + "/restart":
			if req.Method != "POST" {
				return 1
			}
			actions.Add(1)
			status = 204
		default:
			return 1
		}
		fmt.Fprintf(ch, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", status, http.StatusText(status), len(b))
		ch.Write(b)
		return 0
	})
	f.conn.Type = "ssh"
	f.conn.Name = "test"
	var cfg obj
	decode(f.conn.Config, &cfg)
	cfg["restartableUnits"] = []string{"app.service"}
	f.conn.Config = raw(cfg)
	d := workertest.Track(Drivers())["ssh"]
	defs := []gpp.ToolDefinition{{Name: runTool, InputSchema: raw(obj{"properties": obj{"runbook": obj{}}})}}
	tpl := gpp.EndpointContribution{ConnectionID: f.conn.ID, TemplateID: "book", Version: 1, Value: raw(obj{"name": "echo", "command": "echo {name}", "readOnly": true, "params": []obj{{"name": "name", "type": "string", "required": true, "maxLength": 50, "pattern": "[A-Za-z ]+"}}})}
	endpoint, e := d.EndpointTools(gpp.ToolsParams{Endpoint: gpp.EndpointView{Connections: []gpp.ConnectionConfig{f.conn}, Contributions: []gpp.EndpointContribution{tpl}}}, defs)
	if e != nil || !strings.Contains(string(endpoint[0].InputSchema), "echo") {
		t.Fatal("runbook schema", e)
	}
	if b, e := d.ReadResource(ctx, f.session, gpp.ReadResourceParams{Connection: f.conn, URI: base(f.conn) + "/echo"}); e != nil || !bytes.Contains(b, []byte("echo")) {
		t.Fatal("resource")
	}
	if !d.Test(ctx, f.session, gpp.TestParams{Connection: f.conn}).OK {
		t.Fatal("probe")
	}
	ran := map[string]bool{}
	plan := func(name string, args obj) gpp.ExecuteParams {
		t.Helper()
		p := gpp.ExecuteParams{Connection: f.conn, Arguments: raw(args), Tool: name}
		call := gpp.ToolCall{Tool: name, Arguments: p.Arguments}
		cl := d.Classify(gpp.ClassifyParams{Connection: f.conn, Call: call})
		if cl.Kind == gpp.ClassificationDeny {
			t.Fatal(name, cl)
		}
		if cl.Kind == gpp.ClassificationMutation {
			if _, e := d.Execute(ctx, f.session, p); e == nil {
				t.Fatal("unapproved", name)
			}
			prep, e := d.Prepare(ctx, f.session, gpp.PrepareParams{Connection: f.conn, Call: call})
			if e != nil || prep.Outcome != gpp.PreparedApproval {
				t.Fatal("prepare", name, e, prep.Message)
			}
			p.Approved = true
			p.ApprovalID = "approved"
			p.ApprovedPayload = prep.Preview.Payload
			p.PreparedState = prep.PreparedState
		}
		return p
	}
	run := func(name string, args obj) string {
		t.Helper()
		p := plan(name, args)
		v, e := d.Execute(ctx, f.session, p)
		if e != nil || v.IsError {
			t.Fatal(name, e)
		}
		b := string(v.StructuredContent)
		if strings.Contains(b, "PRIVATE") || strings.Contains(b, "forbidden") {
			t.Fatal("mask", name)
		}
		switch name {
		case execTool, runTool, hostTool, unitTool, journalTool, restartTool:
			var out obj
			if decode(v.StructuredContent, &out) != nil || fmt.Sprint(out["exitCode"]) != "0" || out["stdout"] != "stdout ***\n" || out["stderr"] != "stderr ***\n" || fmt.Sprint(out["stdoutBytes"]) != "15" || fmt.Sprint(out["stderrBytes"]) != "15" {
				t.Fatalf("bad shell output for %s: %s", name, b)
			}
		}
		ran[name] = true
		return b
	}
	for _, op := range []string{hostTool, unitTool, journalTool, restartTool} {
		run(op, obj{"unit": "app.service"})
	}
	run(execTool, obj{"command": "id"})
	limited := plan(execTool, obj{"command": "id"})
	limited.Limits = gpp.Limits{MaxOutputBytes: 6, MaxStderrBytes: 3}
	v, e := d.Execute(ctx, f.session, limited)
	var clipped obj
	if e != nil || !v.Truncated || v.TruncatedReason != "output_limit" || decode(v.StructuredContent, &clipped) != nil || clipped["stdout"] != "stdout" || clipped["stderr"] != "std" || fmt.Sprint(clipped["stdoutBytes"]) != "15" {
		t.Fatalf("output budget: %s %v", v.StructuredContent, e)
	}
	if v := run(runTool, obj{"runbook": "echo", "params": obj{"name": "hello world"}}); !strings.Contains(v, "echo 'hello world'") {
		t.Fatal(v)
	}
	for _, call := range []gpp.ToolCall{{Tool: restartTool, Arguments: raw(obj{"unit": "not-allowed.service"})}, {Tool: execTool, Arguments: raw(obj{"command": "id"})}, {Tool: runTool, Arguments: raw(obj{"runbook": "echo", "params": obj{"name": "invalid;"}})}} {
		if cl := d.Classify(gpp.ClassifyParams{Connection: f.conn, Call: call, Policy: gpp.PolicyView{Section: raw(obj{"allowExec": false})}}); cl.Kind != gpp.ClassificationDeny {
			t.Fatal("unsafe", call.Tool)
		}
	}
	target := filepath.Join(f.root, "new.txt")
	run(writeTool, obj{"path": target, "content": "first", "mode": "create", "note": "test"})
	if v := run(listTool, obj{"path": f.root}); !strings.Contains(v, `"name":"new.txt"`) {
		t.Fatal(v)
	}
	if v := run(readTool, obj{"path": target}); !strings.Contains(v, "first") {
		t.Fatal(v)
	}
	// As the descriptor says: . and .. segments, empty segments and a trailing
	// slash are resolved as text before anything is sent.
	for _, p := range []string{f.root + "/missing/../new.txt", f.root + "//./new.txt"} {
		if v := run(readTool, obj{"path": p}); !strings.Contains(v, "first") {
			t.Fatal(p, v)
		}
	}
	if v := run(listTool, obj{"path": f.root + "/"}); !strings.Contains(v, `"name":"new.txt"`) {
		t.Fatal(v)
	}
	if prep, e := d.Prepare(ctx, f.session, gpp.PrepareParams{Connection: f.conn, Call: gpp.ToolCall{Tool: writeTool, Arguments: raw(obj{"path": f.root + "/missing/../other.txt", "content": "x", "mode": "create", "note": "test"})}}); e != nil || !strings.Contains(string(prep.Preview.Payload), `"path":"`+f.root+`/other.txt"`) {
		t.Fatalf("resolved write: %v %+v", e, prep)
	}
	change := obj{"path": target, "content": "second", "mode": "replace", "note": "test"}
	pending := plan(writeTool, change)
	if e := os.WriteFile(target, []byte("external update"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := d.Execute(ctx, f.session, pending); e == nil {
		t.Fatal("stale approval")
	}
	if b, _ := os.ReadFile(target); string(b) != "external update" {
		t.Fatal("overwritten")
	}
	run(writeTool, change)
	if b, _ := os.ReadFile(target); string(b) != "second" {
		t.Fatal("replace")
	}
	if v := run(psTool, obj{}); !strings.Contains(v, `"name":"test"`) {
		t.Fatal(v)
	}
	if v := run(inspectTool, obj{"container": "test"}); !strings.Contains(v, `"environment":["SECRET"]`) {
		t.Fatal(v)
	}
	if v := run(logsTool, obj{"container": "test"}); !strings.Contains(v, "line ***") {
		t.Fatal(v)
	}
	action := obj{"container": "test", "action": "restart", "note": "test"}
	pending = plan(actionTool, action)
	recreated.Store(true)
	if _, e := d.Execute(ctx, f.session, pending); e == nil || actions.Load() != 0 {
		t.Fatal("container identity")
	}
	run(actionTool, action)
	if actions.Load() != 1 || len(ran) != 13 {
		t.Fatal(ran)
	}
}

// The Java connector's cases: the file tools keep its rules.
func TestCredentialNames(t *testing.T) {
	for _, p := range []string{
		"/etc/ssl/server.pem", "/srv/tls/app.key", "/srv/certs/client.p12", "/srv/certs/store.pfx",
		"/srv/AuthKey_ABC.p8", "/srv/java/cacerts.jks", "/srv/java/app.keystore", "/srv/putty.ppk", "/srv/team.kdbx",
		"/etc/krb5.keytab", "/srv/vpn/client.ovpn", "/srv/backup.gpg",
		"/home/deploy/id_rsa", "/home/deploy/id_rsa.pub", "/tmp/id_ed25519", "/tmp/id_ecdsa_sk", "/srv/deploy_rsa",
		"/srv/github-ed25519", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_rsa_key.bak",
		"/srv/app/.env", "/srv/app/.env.local", "/srv/app/.env.production", "/srv/app/.envrc", "/srv/app/prod.env",
		"/srv/app/.ENV", "/home/deploy/.aws/credentials", "/srv/credentials.json", "/srv/gcp-credentials.json",
		"/home/deploy/.git-credentials", "/srv/client_secret.json", "/srv/k8s/db-secret.yaml",
		"/srv/passwords.txt", "/srv/.vault_pass", "/etc/nginx/.htpasswd", "/etc/security/opasswd",
		"/var/lib/rancher/k3s/server/token", "/var/lib/rancher/k3s/server/node-token", "/home/u/.vault-token",
		"/srv/api.token", "/srv/access_token.json", "/etc/letsencrypt/accounts/x/private_key.json",
		"/etc/letsencrypt/live/x/privkey.pem", "/home/u/.netrc", "/home/u/.pgpass", "/home/u/.my.cnf",
		"/home/u/.npmrc", "/home/u/.pypirc", "/home/u/.yarnrc.yml", "/home/u/.dockercfg", "/home/u/.s3cfg",
		"/home/u/.terraformrc", "/srv/infra/terraform.tfstate", "/srv/infra/terraform.tfstate.backup",
		"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/master.passwd",
		"/home/u/.kube/config", "/srv/kubeconfig", "/srv/kubeconfig.yaml", "/srv/prod.kubeconfig",
		"/etc/kubernetes/admin.conf", "/etc/kubernetes/kubelet.conf", "/etc/rancher/k3s/k3s.yaml",
		"/home/u/.ssh/config2", "/home/u/.ssh/deploy", "/home/u/.gnupg/pubring.kbx", "/home/u/.docker/config.json",
		"/home/u/.config/gcloud/credentials.db", "/home/u/.config/gh/hosts.yml", "/home/u/.password-store/x",
		"/etc/ssl/private/site.crt", "/etc/pki/tls/private/x", "/run/secrets/db",
		"/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
		"/var/lib/kubelet/pods/p/volumes/kubernetes.io~secret/s/data", "/home/u/.bash_history",
		"/root/.mysql_history", "/home/u/.local/share/keyrings/login.keyring", "/srv/wallet.dat",
		"/home/u/.config/rclone/rclone.conf", "/srv/app/.env~", "/srv/app/.env.bak",
		// İ (U+0130) lower-cases to i and a combining dot, as in Java, so
		// these are other files than config and authorized_keys, which may be
		// read.
		"/home/u/.ssh/conf\u0130g", "/home/u/.ssh/author\u0130zed_keys",
	} {
		if credential(p, false) == "" || credential(p, true) == "" {
			t.Errorf("%s is not named like a credential", p)
		}
	}
	for _, p := range []string{"/etc/nginx/nginx.conf", "/etc/hosts", "/etc/passwd", "/etc/passwd-", "/etc/group",
		"/srv/app/config.yaml", "/srv/app/tokenizer.json", "/var/log/syslog", "/etc/ssh/sshd_config",
		"/etc/ssh/ssh_host_ed25519_key.pub", "/home/u/.ssh/known_hosts", "/home/u/.ssh/authorized_keys",
		"/home/u/.ssh/config", "/srv/app/.env/bin/activate", "/srv/README.md", "/etc/sudoers",
		"/etc/letsencrypt/live/x/fullchain.crt", "/srv/app/environment.ts", "/"} {
		if held := credential(p, false); held != "" {
			t.Errorf("%s is named like a file that holds %s", p, held)
		}
	}
	// What the refusal names, and nothing in .ssh is written.
	for _, c := range []struct {
		path  string
		write bool
		want  string
	}{
		{"/home/u/.ssh/authorized_keys", true, "SSH keys (in .ssh)"},
		{"/home/u/.ssh/config", true, "SSH keys (in .ssh)"},
		{"/home/u/.ssh/known_hosts", false, ""},
		{"/home/u/.ssh/conf\u0130g", false, "SSH keys (in .ssh)"},
		{"/home/u/.ssh/sub/known_hosts", false, "SSH keys (in .ssh)"},
		{"/home/u/.ssh/id_ed25519", false, "SSH keys (in .ssh)"},
		{"/etc/nginx/nginx.conf", true, ""},
		{"/home/u/.aws/config", false, "keys or credentials (in .aws)"},
		{"/home/u/.config/gh/hosts.yml", false, "keys or credentials (in .config/gh)"},
		{"/home/u/.config/gh", false, ""},
		{"/etc/ssl/private/site.crt", false, "private keys (in ssl/private)"},
		{"/private/notes.txt", false, ""},
		{"/run/secrets/db", false, "secrets (in run/secrets)"},
		{"/home/u/.local/share/keyrings/login.keyring", false, "keys (in a keyring)"},
		{"/share/keyrings/x", false, ""},
		{"/etc/kubernetes/admin.conf", false, "a kubeconfig"},
		{"/srv/app/.env.bak~", false, ".env settings"},
		{"/tmp/id_ed25519.old", false, "SSH keys"},
		{"/srv/terraform.tfstate", false, "Terraform state"},
		{"/srv/prod.kubeconfig", false, "a kubeconfig"},
		{"/etc/ssl/server.pem", false, "keys"},
		{"/srv/private-key.txt", false, "keys"},
		{"/srv/credentials.json", false, "credentials"},
		{"/srv/client_secret.json", false, "secrets"},
		{"/srv/.vault_pass", false, "passwords"},
		{"/etc/passwd", false, ""},
		{"/srv/api.token", false, "a token"},
		{"/srv/tokenizer.json", false, ""},
		{"/etc/shadow-", false, "password hashes"},
		{"/home/u/.netrc", false, "credentials"},
		{"/root/.mysql_history", false, "a shell history, where typed passwords end up"},
	} {
		if got := credential(c.path, c.write); got != c.want {
			t.Errorf("credential(%s, %v) = %q, want %q", c.path, c.write, got, c.want)
		}
	}
	for p, want := range map[string]bool{"/proc/self/environ": true, "/proc": true, "/sys/kernel/x": true, "/dev/sda": true, "/devops/notes.md": false, "/processes": false} {
		if pseudo(p) != want {
			t.Errorf("pseudo(%s) = %v", p, !want)
		}
	}
}

// The Java connector's cases for paths (RemotePathsTest).
func TestResolvedPathsFollowTheJavaRules(t *testing.T) {
	for in, want := range map[string]string{
		"/srv/app/../data":            "/srv/data",
		"//etc///nginx/./nginx.conf":  "/etc/nginx/nginx.conf",
		"/etc/nginx/":                 "/etc/nginx",
		"/../../etc/hosts":            "/etc/hosts",
		"/":                           "/",
		"/a/b/../../..":               "/",
		"/srv/we ird'name $(id).conf": "/srv/we ird'name $(id).conf",
		"/srv/日本語/ファイル.txt":           "/srv/日本語/ファイル.txt",
		"/srv/" + strings.Repeat("é", 127) + "x":   "/srv/" + strings.Repeat("é", 127) + "x",
		"/" + strings.Repeat("abc/", 1023) + "abc": "/" + strings.Repeat("abc/", 1023) + "abc",
	} {
		if got := resolved(in); got != want {
			t.Errorf("resolved(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"etc/hosts", "./etc/hosts", "../etc/hosts", "~/notes.txt", "", "C:\\Windows",
		"/etc/ho\nsts", "/etc/\x00hosts", "/etc/\x1b[31mhosts", "/etc/\u202ehosts", "/etc/\u200bhosts", "/etc/\u2028hosts",
		"/etc/\u0085hosts", "/etc/\x7fhosts", "/srv/a\\b", "/" + strings.Repeat("a", 4096), "/srv/" + strings.Repeat("é", 128),
		"/srv/" + strings.Repeat("é", 128) + "/..", "/" + strings.Repeat("abc/", 1024)} {
		if got := resolved(in); got != "" {
			t.Errorf("resolved(%q) = %q, want a refusal", in, got)
		}
	}
}

func TestFileToolsRefuseCredentialNames(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var ran atomic.Int32
	f := server(t, func(string, crypto.Channel) uint32 { ran.Add(1); return 0 })
	f.conn.Type, f.conn.Name = "ssh", "test"
	d := Drivers()["ssh"]
	classify := func(tool string, args obj) gpp.Classification {
		return d.Classify(gpp.ClassifyParams{Connection: f.conn, Call: gpp.ToolCall{Tool: tool, Arguments: raw(args)}})
	}
	for _, p := range []string{"/home/deploy/.ssh/id_ed25519", "/srv/app/.env", "/etc/shadow", "/srv/infra/terraform.tfstate", "/home/deploy/.kube/config"} {
		if v := classify(readTool, obj{"path": p}); v.Kind != gpp.ClassificationDeny || !strings.Contains(v.Reason, p+" is named like a file that holds") || !strings.Contains(v.Reason, "so ssh_read_file doesn't read it.") {
			t.Errorf("read %s: %+v", p, v)
		}
		if v := classify(writeTool, obj{"path": p, "content": "x", "mode": "replace", "note": "test"}); v.Kind != gpp.ClassificationDeny || !strings.Contains(v.Reason, "so ssh_write_file doesn't write it.") {
			t.Errorf("write %s: %+v", p, v)
		}
	}
	if v := classify(writeTool, obj{"path": "/home/u/.ssh/authorized_keys", "content": "ssh-ed25519 AAAA", "mode": "replace", "note": "test"}); v.Kind != gpp.ClassificationDeny || !strings.Contains(v.Reason, "holds SSH keys (in .ssh)") {
		t.Errorf("authorized_keys: %+v", v)
	}
	// The rules judge the resolved path, and a segment that .. removes must
	// still be one the person can read.
	if v := classify(readTool, obj{"path": "/home/deploy/.ssh/keys/../id_ed25519"}); v.Kind != gpp.ClassificationDeny || !strings.Contains(v.Reason, "/home/deploy/.ssh/id_ed25519 is named like a file that holds") {
		t.Errorf("resolved credential path: %+v", v)
	}
	for _, p := range []string{"/srv/\u202e/../app.conf", "/srv/app\u2028.conf", "/srv/app\u2029.conf", "/srv/a\\b/../app.conf", "srv/app.conf", "/srv/" + strings.Repeat("a", 4096) + "/../app.conf"} {
		if v := classify(readTool, obj{"path": p}); v.Kind != gpp.ClassificationDeny || v.Reason != invalid.Error() {
			t.Errorf("read %q: %+v", p, v)
		}
	}
	if v := classify(writeTool, obj{"path": "/srv/app.conf", "content": "a\u2028b", "mode": "replace", "note": "test"}); v.Kind != gpp.ClassificationDeny || v.Reason != invalid.Error() {
		t.Errorf("a line separator in content: %+v", v)
	}
	if v := classify(readTool, obj{"path": "/srv/../../etc/../srv/app.conf"}); v.Kind != gpp.ClassificationRead {
		t.Errorf(".. at the root: %+v", v)
	}
	if v := classify(readTool, obj{"path": "/home/u/.ssh/authorized_keys"}); v.Kind == gpp.ClassificationDeny {
		t.Errorf("reading authorized_keys: %+v", v)
	}
	if v := classify(readTool, obj{"path": "/proc/self/environ"}); v.Kind != gpp.ClassificationDeny || !strings.Contains(v.Reason, "is in /proc, /sys or /dev, which hold no regular files: ssh_read_file reads text files.") {
		t.Errorf("/proc: %+v", v)
	}
	// A folder's names are listed; its keys are never read.
	for _, p := range []string{"/home/deploy/.ssh", "/home/deploy/.ssh/keys", "/srv/app/.env", "/home/u/.aws/cli"} {
		if v := classify(listTool, obj{"path": p}); v.Kind != gpp.ClassificationRead {
			t.Errorf("list %s: %+v", p, v)
		}
	}
	// Prepare and execute refuse before anything is read or written.
	secret := filepath.Join(f.root, ".env")
	if e := os.WriteFile(secret, []byte("API_KEY=PRIVATE\n"), 0600); e != nil {
		t.Fatal(e)
	}
	write := obj{"path": secret, "content": "API_KEY=x\n", "mode": "replace", "note": "test"}
	call := gpp.ToolCall{Tool: writeTool, Arguments: raw(write)}
	if prep, e := d.Prepare(ctx, f.session, gpp.PrepareParams{Connection: f.conn, Call: call}); e != nil || prep.Outcome != gpp.PreparedReject || prep.Message != secret+" is named like a file that holds .env settings, so ssh_write_file doesn't write it. The file tools never read or write keys, credentials, tokens, .env settings, Terraform state or password hashes." {
		t.Fatalf("prepare: %v %+v", e, prep)
	}
	approved := raw(obj{"tool": writeTool, "mode": "replace", "path": secret, "sha256": digest([]byte("API_KEY=x\n")), "bytes": 10, "sha256Before": digest([]byte("API_KEY=PRIVATE\n"))})
	if _, e := d.Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: writeTool, Arguments: call.Arguments, Approved: true, ApprovalID: "approved", ApprovedPayload: approved}); e == nil || !strings.Contains(e.Error(), "doesn't write it") {
		t.Fatalf("an approved write: %v", e)
	}
	if b, _ := os.ReadFile(secret); string(b) != "API_KEY=PRIVATE\n" {
		t.Fatal("written")
	}
	if v, e := d.Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: readTool, Arguments: raw(obj{"path": secret})}); e == nil || !strings.Contains(e.Error(), "doesn't read it") || strings.Contains(string(v.StructuredContent), "API_KEY") {
		t.Fatalf("a read: %v", e)
	}
	if ran.Load() != 0 {
		t.Fatal("a command ran")
	}
}

// The person approves the diff against the file as it is; the model, which
// asked for the write, sees only the text it sent, and no digest of the file
// before or after the write.
func TestWritePreviewKeepsTheFileFromTheModel(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	f := server(t, nil)
	f.conn.Type, f.conn.Name = "ssh", "test"
	d := Drivers()["ssh"]
	target := filepath.Join(f.root, "app.conf")
	old := "DB_HOST=db\nDB_PASS=hunter2\nAPI_URL=https://api.internal\n"
	if e := os.WriteFile(target, []byte(old), 0600); e != nil {
		t.Fatal(e)
	}
	prepare := func(path, mode, content string) (gpp.ExecuteParams, *gpp.ActionPreview) {
		t.Helper()
		args := raw(obj{"path": path, "content": content, "mode": mode, "note": "test"})
		prep, e := d.Prepare(ctx, f.session, gpp.PrepareParams{Connection: f.conn, Call: gpp.ToolCall{Tool: writeTool, Arguments: args}})
		if e != nil || prep.Outcome != gpp.PreparedApproval || prep.Preview == nil {
			t.Fatalf("prepare: %v %+v", e, prep)
		}
		return gpp.ExecuteParams{Connection: f.conn, Tool: writeTool, Arguments: args, Approved: true, ApprovalID: "approved", ApprovedPayload: prep.Preview.Payload, PreparedState: prep.PreparedState}, prep.Preview
	}
	// written checks the result of an approved replace with content.
	written := func(res gpp.ToolResult, content string) {
		t.Helper()
		var out obj
		if decode(res.StructuredContent, &out) != nil || out["path"] != target || out["mode"] != "replace" || fmt.Sprint(out["bytes"]) != fmt.Sprint(len(content)) {
			t.Fatalf("the write's result: %s", res.StructuredContent)
		}
		for _, k := range []string{"sha256", "sha256Before"} {
			if _, ok := out[k]; ok {
				t.Errorf("the write's result holds %s", k)
			}
		}
		for _, d := range []string{digest([]byte(old)), digest([]byte(content))} {
			if bytes.Contains(raw(res), []byte(d)) {
				t.Errorf("the write's result holds the digest %s", d)
			}
		}
	}
	head := "--- " + target + "\n+++ " + target + "\n"
	model := head + fmt.Sprintf("The current file (%d bytes) is shown to the person only.\n", len(old))
	_, v := prepare(target, "replace", "DB_HOST=db2\n")
	// The approved payload keeps the file's digest for execute to check, and
	// GRAI keeps it from the model whatever the model's arguments hold.
	if !slices.Equal(v.ModelHidden, []string{"sha256Before"}) {
		t.Fatalf("the payload kept from the model: %q", v.ModelHidden)
	}
	if v.Text != head+"-DB_HOST=db\n-DB_PASS=hunter2\n-API_URL=https://api.internal\n+DB_HOST=db2\n" {
		t.Fatalf("the person's diff: %q", v.Text)
	}
	if v.ModelText != model+"+DB_HOST=db2\n" {
		t.Fatalf("the model's text: %q", v.ModelText)
	}
	for _, leak := range []string{"hunter2", "DB_PASS", "API_URL", "DB_HOST=db\n", digest([]byte(old))} {
		if strings.Contains(v.ModelText, leak) {
			t.Errorf("the model sees %q", leak)
		}
	}
	// The same text still goes to the person, and the model can't tell.
	p, v := prepare(target, "replace", old)
	if v.Text != head+"The file already holds the requested text, so the write would not change its content.\n" {
		t.Fatalf("the person's card: %q", v.Text)
	}
	if v.ModelText != model+"+DB_HOST=db\n+DB_PASS=hunter2\n+API_URL=https://api.internal\n" {
		t.Fatalf("the model's text: %q", v.ModelText)
	}
	var payload obj
	if decode(v.Payload, &payload) != nil || payload["sha256Before"] != digest([]byte(old)) {
		t.Fatalf("the approved payload: %s", v.Payload)
	}
	// Its result names no digest: the new one, equal to the old one here,
	// would be masked with it and tell the model that nothing changed.
	res, e := d.Execute(ctx, f.session, p)
	if e != nil {
		t.Fatalf("an approved write of the same text: %v", e)
	}
	written(res, old)
	if b, _ := os.ReadFile(target); string(b) != old {
		t.Fatalf("after the write: %q", b)
	}
	p, _ = prepare(target, "replace", "DB_HOST=db3\n")
	if res, e = d.Execute(ctx, f.session, p); e != nil {
		t.Fatalf("an approved write of new text: %v", e)
	}
	written(res, "DB_HOST=db3\n")
	if b, _ := os.ReadFile(target); string(b) != "DB_HOST=db3\n" {
		t.Fatalf("after the write: %q", b)
	}
	// A new file holds only what the model sent.
	_, v = prepare(filepath.Join(f.root, "new.conf"), "create", "A=1")
	if v.ModelText != "" || v.Text != "--- "+filepath.Join(f.root, "new.conf")+"\n+++ "+filepath.Join(f.root, "new.conf")+"\n+A=1\n\\ No newline at end of file\n" || !slices.Equal(v.ModelHidden, []string{"sha256Before"}) {
		t.Fatalf("create: %q, %q, %q", v.Text, v.ModelText, v.ModelHidden)
	}
}

// A command whose channel cannot open before its time runs out is reported
// as a timeout, like one that runs out of it.
func TestCommandTimesOutWaitingForItsChannel(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	f := server(t, func(string, crypto.Channel) uint32 { return 0 }, func(f *fixture) { f.delay = 3 * time.Second })
	f.conn.Type, f.conn.Name = "ssh", "test"
	start := time.Now()
	v, e := Drivers()["ssh"].Execute(ctx, f.session, gpp.ExecuteParams{Connection: f.conn, Tool: hostTool, Arguments: raw(obj{}), Limits: gpp.Limits{CommandTimeoutMs: 500}})
	var out obj
	if e == nil {
		decode(v.StructuredContent, &out)
	}
	if took := time.Since(start); e != nil || !v.IsError || v.TruncatedReason != "timeout" || out["timedOut"] != true || took > 2500*time.Millisecond {
		t.Fatalf("no channel within the limit: %v after %v, %s", e, took, v.StructuredContent)
	}
}
