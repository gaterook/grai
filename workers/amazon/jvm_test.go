package amazon

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
)

var testLimits = gpp.Limits{MaxRows: 100, MaxCellChars: 1024, MaxResponseBytes: 1 << 20, MaxRequestBytes: 1 << 20, ToolTimeoutMs: 10000, StatementTimeoutMs: 5000, CommandTimeoutMs: 5000, MaxRangeMs: 86400000}

func connection() gpp.ConnectionConfig {
	return gpp.ConnectionConfig{ID: "fixture", Name: "fixture", Type: "aws", Version: 1, Env: gpp.EnvDev, Config: raw(obj{"regions": []string{"eu-west-1", "eu-central-1"}, "credentials": obj{"source": "accessKey", "accessKeyId": "AKIA1234567890123456"}}), SecretFields: []string{"/credentials/secretAccessKey"}, Metadata: raw(obj{"account": "123456789012"})}
}
func reference(t *testing.T) *gpp.HostProcess {
	root := os.Getenv("GRAI_AWS_JVM")
	if root == "" {
		return nil
	}
	m := gpp.NewHostManager(gpp.HostManagerConfig{GraiHome: t.TempDir(), PluginHostJar: filepath.Join(root, "plugin-host.jar"), CoreVersion: "0.1.0", DisableSandbox: true}, gpp.NewSecretCallbackRegistry())
	t.Cleanup(func() { m.ShutdownAll(context.Background()) })
	host, e := m.GetOrStart(t.Context(), gpp.HostSpec{ID: "aws", Version: "2.1.1", JarPath: filepath.Join(root, "modules", "aws-2.1.1.jar"), SandboxMode: gpp.SandboxTrustedFirstParty})
	if e != nil {
		t.Fatal(e)
	}
	return host
}
func TestJvmCatalog(t *testing.T) {
	h := reference(t)
	if h == nil {
		t.Skip("Set GRAI_AWS_JVM to a built JVM runtime to compare the offline API operation sets.")
	}
	idx, e := index()
	if e != nil {
		t.Fatal(e)
	}
	n := 0
	for _, svc := range slices.Sorted(maps.Keys(idx.Services)) {
		x := gpp.DescribeConnectionParams{Generation: "aws@2.1.1", Connection: connection(), CallID: "fixture", CallToken: "fixture", TimeoutMs: 10000, Limits: testLimits, Object: svc}
		v, e := h.DescribeConnection(t.Context(), x)
		if e != nil {
			t.Fatal(svc, e)
		}
		var info obj
		if decode(v.Value, &info) != nil {
			t.Fatal(svc, "no response")
		}
		jvm := object(info["api"])
		native := describeAPI(svc, idx)
		if jvm == nil || native == nil || jvm["service"] != native["service"] || jvm["callable"] != native["callable"] {
			t.Errorf("service mismatch %s", svc)
			continue
		}
		for _, key := range []string{"reads", "changes", "refused"} {
			seen := map[string]bool{}
			for _, k := range texts(jvm[key]) {
				seen[k] = true
				n++
			}
			ops, _ := native[key].([]string)
			for _, k := range ops {
				if !seen[k] {
					t.Errorf("%s %s classified %s in Go only", svc, k, key)
				}
				delete(seen, k)
			}
			if len(seen) > 0 {
				t.Errorf("%s %v classified %s in JVM only", svc, slices.Sorted(maps.Keys(seen)), key)
			}
		}
	}
	t.Log(n, "operation classifications compared")
}
