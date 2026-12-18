// Package storetest compares search and vector fixture results to the optional
// JVM reference runtime. Nothing in a shipped connector imports this package.
package storetest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

type Compare func(gpp.ConnectionConfig, string, string, gpp.ClassificationKind, json.RawMessage)

// JVM runs each fixture against both implementations when GRAI_SEARCH_JVM
// points at a built JVM runtime. Compile only when a fixture needs a reference.
func JVM(t *testing.T, reply func(string, string, map[string]any) (int, string)) Compare {
	t.Helper()
	dir := os.Getenv("GRAI_SEARCH_JVM")
	classpath := ""
	return func(conn gpp.ConnectionConfig, tool, args string, kind gpp.ClassificationKind, result json.RawMessage) {
		t.Helper()
		if dir == "" {
			return
		}
		if classpath == "" {
			out := t.TempDir()
			classpath = strings.Join([]string{out, filepath.Join(dir, "modules", "search-2.1.1.jar"), filepath.Join(dir, "plugin-host.jar")}, string(os.PathListSeparator))
			fixtures := filepath.Join("..", "..", "jvm", "connectors", "search", "src", "test", "java", "com", "gaterook", "connectors", "search")
			reference := filepath.Join("..", "internal", "store", "storetest", "testdata", "Reference.java")
			cmd := exec.CommandContext(t.Context(), "javac", "-proc:none", "-cp", classpath, "-d", out, filepath.Join(fixtures, "TestCtx.java"), filepath.Join(fixtures, "TestSecrets.java"), reference)
			if data, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("JVM fixtures: %s %v", data, err)
			}
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			d := json.NewDecoder(r.Body)
			d.UseNumber()
			_ = d.Decode(&body)
			status, data := reply(r.Method, r.URL.RequestURI(), body)
			if status == 0 {
				t.Errorf("unexpected JVM request %s %s", r.Method, r.URL.RequestURI())
				status = 500
			}
			if conn.Type == "pinecone" {
				data = strings.ReplaceAll(data, "docs-123.svc.us-east-1.pinecone.io", r.Host)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, data)
		}))
		defer server.Close()
		var cfg map[string]any
		if err := json.Unmarshal(conn.Config, &cfg); err != nil {
			t.Fatal(err)
		}
		switch conn.Type {
		case "pinecone", "algolia", "azure-ai-search":
			// The JVM fixture overrides the cloud host in the constructor.
		default:
			cfg["url"] = server.URL
		}
		payload, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "java", "-cp", classpath, "com.gaterook.connectors.search.Reference", conn.Type, string(payload), tool, args, server.URL, string(kind))
		out, err := cmd.Output()
		if err != nil {
			if fail, ok := err.(*exec.ExitError); ok {
				err = fmt.Errorf("%w: %s", err, fail.Stderr)
			}
			t.Errorf("JVM %s %s: %v", tool, args, err)
			return
		}
		if kind == gpp.ClassificationDeny {
			return
		}
		if conn.Type == "pinecone" {
			out = bytes.ReplaceAll(out, []byte(server.Listener.Addr().String()), []byte("docs-123.svc.us-east-1.pinecone.io"))
		}
		var got, want any
		if json.Unmarshal(result, &got) != nil || json.Unmarshal(out, &want) != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s %s: Go %s JVM %s", tool, args, result, out)
		}
	}
}
