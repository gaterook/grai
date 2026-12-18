package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
)

type testSecrets string

func (secret testSecrets) HandleNotification(string, json.RawMessage) {}
func (secret testSecrets) HandleRequest(_ context.Context, method string, raw json.RawMessage) (any, error) {
	var p gpp.SecretFieldParams
	if json.Unmarshal(raw, &p) == nil && p.CallToken == "test-token" && p.Field == "/credentials/password" {
		switch method {
		case gpp.MethodSecretsMeta:
			return gpp.SecretMetaResult{Set: true, Source: "local"}, nil
		case gpp.MethodSecretsGet:
			return gpp.SecretResult{Encoding: "utf8", Value: string(secret)}, nil
		}
	}
	return nil, errors.New("secret denied")
}

// GRAI_SQL_TEST_DOCKER=1 go test -run TestRemoteDatabases
// Uses local images only, with disposable volumes and a new loopback port.
func TestRemoteDatabases(t *testing.T) {
	if os.Getenv("GRAI_SQL_TEST_DOCKER") != "1" {
		t.Skip("set GRAI_SQL_TEST_DOCKER=1 to run local database integration tests")
	}
	for _, image := range []string{"postgres:16.13", "mysql:8.4.10", "mariadb:11.4.5"} {
		t.Run(image, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			nonce := make([]byte, 16)
			rand.Read(nonce)
			secret := hex.EncodeToString(nonce)
			kind, port := "mysql", "3306"
			name := "grai-sql-probe-" + secret[:8]
			env := []string{"-e", "MYSQL_USER=reader", "-e", "MYSQL_PASSWORD=" + secret, "-e", "MYSQL_DATABASE=app", "-e", "MYSQL_RANDOM_ROOT_PASSWORD=yes"}
			seed := []string{"exec", "-e", "MYSQL_PWD=" + secret, name, "mysql", "-ureader", "app", "-e"}
			if strings.HasPrefix(image, "postgres") {
				kind, port = "postgres", "5432"
				env = []string{"-e", "POSTGRES_USER=reader", "-e", "POSTGRES_PASSWORD=" + secret, "-e", "POSTGRES_DB=app"}
				seed = []string{"exec", "-e", "PGPASSWORD=" + secret, name, "psql", "-h", "127.0.0.1", "-U", "reader", "-d", "app", "-c"}
			} else if strings.HasPrefix(image, "mariadb") {
				seed[4] = "mariadb"
			}
			start := append([]string{"run", "--pull=never", "--rm", "-d", "--name", name, "-p", "127.0.0.1::" + port}, env...)
			if out, err := exec.CommandContext(ctx, "docker", append(start, image)...).CombinedOutput(); err != nil {
				t.Fatalf("docker run: %v %s", err, out)
			}
			defer func() {
				if err := exec.Command("docker", "rm", "-f", "-v", name).Run(); err != nil {
					t.Errorf("cleanup: %v", err)
				}
			}()
			addr, err := exec.CommandContext(ctx, "docker", "port", name, port+"/tcp").Output()
			if err != nil {
				t.Fatal(err)
			}
			endpoint := strings.TrimSpace(string(addr))
			host, port, err := net.SplitHostPort(endpoint)
			if err != nil || host != "127.0.0.1" {
				t.Fatal(endpoint, err)
			}
			n, err := strconv.Atoi(port)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "mysql" {
				seed = append(seed[:len(seed)-1], "-h", "127.0.0.1", "-e")
			}
			seed = append(seed, "CREATE TABLE notes (id INTEGER PRIMARY KEY, body VARCHAR(32)); INSERT INTO notes VALUES(1,'hello');")
			for {
				if out, err := exec.CommandContext(ctx, "docker", seed...).CombinedOutput(); err == nil {
					break
				} else if ctx.Err() != nil {
					t.Fatalf("database initialization: %v %s", err, out)
				}
				time.Sleep(time.Second)
			}
			peer := rpc(t, t.TempDir(), testSecrets(secret))
			conn := gpp.ConnectionConfig{Name: "sample", Type: kind, SecretFields: []string{"/credentials/password"}, Config: json.RawMessage(fmt.Sprintf(`{"connection":{"host":"127.0.0.1","port":%d,"database":"app","sslMode":"disable"},"credentials":{"user":"reader"}}`, n))}
			grant := gpp.EgressGrant{Hosts: []string{host}, TCP: []string{endpoint}, AllowPrivate: []string{"127.0.0.0/8"}}
			res, err := peer.Call(ctx, gpp.MethodConnectorTest, gpp.TestParams{Connection: conn, CallToken: "test-token", Generation: generation, Egress: grant})
			var test gpp.TestResult
			if err != nil || json.Unmarshal(res, &test) != nil || !test.OK {
				t.Fatalf("test failed: %v %s", err, res)
			}
			for tool, arg := range map[string]string{"sql_list_schemas": `{"pattern":"not%"}`, "sql_describe_table": `{"table":"notes"}`, "sql_query": `{"sql":"SELECT id,body FROM notes WHERE body = 'hello'"}`} {
				data, err := peer.Call(ctx, gpp.MethodConnectorExecute, gpp.ExecuteParams{Generation: generation, CallToken: "test-token", Tool: tool, Connection: conn, Egress: grant, Arguments: json.RawMessage(arg), Limits: gpp.Limits{MaxRows: 10, MaxResponseBytes: 1 << 20}})
				if err != nil || !strings.Contains(string(data), "notes") || tool == "sql_query" && !strings.Contains(string(data), "hello") {
					t.Fatalf("%s failed: %v %s", tool, err, data)
				}
			}
		})
	}
}
