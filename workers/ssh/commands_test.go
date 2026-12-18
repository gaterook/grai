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
