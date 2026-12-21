package neo4j

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/worker"
	bolt "github.com/neo4j/neo4j-go-driver/v6/neo4j"
	"github.com/neo4j/neo4j-go-driver/v6/neo4j/config"
)

// TestRealServer runs a short session through the guarded relay against a
// real Neo4j server. It runs only when GRAI_NEO4J_DOCKER names a local Neo4j
// image, which it starts without pulling and removes afterwards.
func TestRealServer(t *testing.T) {
	image := os.Getenv("GRAI_NEO4J_DOCKER")
	if image == "" {
		t.Skip("set GRAI_NEO4J_DOCKER to a local Neo4j image")
	}
	secret := make([]byte, 12)
	rand.Read(secret)
	password := hex.EncodeToString(secret)
	name := "c4-neo-" + hex.EncodeToString(secret[:4])
	docker := func(timeout time.Duration, args ...string) string {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	docker(2*time.Minute, "run", "--pull=never", "--rm", "-d", "--name", name, "-p", "127.0.0.1::7687", "-e", "NEO4J_AUTH=neo4j/"+password, image)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		exec.CommandContext(ctx, "docker", "rm", "-f", name).Run()
	})
	addr := strings.Split(docker(time.Minute, "port", name, "7687/tcp"), "\n")[0]
	session := worker.Session{
		Secret: func(context.Context, string) (string, error) { return password, nil },
		Dial: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
		},
	}
	connection := gpp.ConnectionConfig{Type: "neo4j", Name: "Real", Config: json.RawMessage(`{"uri":"bolt://localhost","database":"neo4j","authentication":{"user":"neo4j"}}`)}
	do := func(tool, cypher string) (gpp.ToolResult, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		args, _ := json.Marshal(map[string]any{"cypher": cypher})
		p := gpp.ExecuteParams{Connection: connection, Tool: tool, Limits: gpp.Limits{MaxRows: 100, MaxCellChars: 1000, MaxResponseBytes: 1 << 20}, Arguments: args}
		if tool == execute {
			p.Approved, p.ApprovedPayload = true, args
		}
		return perform(ctx, session, p)
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		_, err := do(query, "RETURN 1 AS x")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server did not answer: %v", err)
		}
		time.Sleep(time.Second)
	}

	writing := `CREATE (a:C4Probe {name: 'a', at: datetime('2024-05-01T10:00:00[Europe/Paris]'), offset: datetime('2024-05-01T10:00:00+02:00'),
		local: localdatetime('2024-05-01T10:00:00'), day: date('2024-05-01'), clock: time('10:00:00+01:00'), localClock: localtime('10:00:00'),
		span: duration('P1Y2M3DT4H5M6.007S'), flat: point({x: 1.5, y: 2.5}), solid: point({x: 1, y: 2, z: 3}), geo: point({latitude: 50.1, longitude: 4.2}),
		text: 'é', list: [1, 2, 3]})-[:LINKS {weight: 1.5}]->(b:C4Probe {name: 'b'}) RETURN a.name AS name`
	result, err := do(execute, writing)
	if facts := string(result.StructuredContent); err != nil || !strings.Contains(facts, `"committed":true`) || !strings.Contains(facts, `"nodesCreated":2`) {
		t.Fatalf("write: %v %+v", err, result)
	}
	reading := `MATCH p = (a:C4Probe {name: 'a'})-[r:LINKS]->(b) RETURN p, a, r, a.at AS at, a.offset AS offset, a.local AS local, a.day AS day,
		a.clock AS clock, a.localClock AS localClock, a.span AS span, a.flat AS flat, a.solid AS solid, a.geo AS geo,
		datetime('2024-01-01T00:00:00[America/Argentina/Buenos_Aires]') AS zoned, [1, 2.5, 'x', true, null] AS mixed, {k: 1, m: {n: [1]}} AS nested,
		9007199254740993 AS big, -1.5e300 AS tiny`
	result, err = do(query, reading)
	if err != nil || result.Table == nil || len(result.Table.Rows) != 1 {
		t.Fatalf("read: %v %+v", err, result)
	}
	row, _ := json.Marshal(result.Table.Rows[0])
	for _, want := range []string{`"2024-05-01T10:00:00+02:00[Europe/Paris]"`, `"2024-01-01T00:00:00-03:00[America/Argentina/Buenos_Aires]"`, `"crs":"wgs-84"`, `"crs":"cartesian-3d"`, `"length":1`, `"P1Y2M3DT4H5M6.007S"`} {
		if !strings.Contains(string(row), want) {
			t.Errorf("the row lacks %s: %s", want, row)
		}
	}

	// The driver reads the same values with and without the guard.
	s, err := parseSettings(connection)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c, err := open(ctx, session, s, testLimits, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	var guarded [][]any
	err = c.transaction("neo4j", "test", false, 10, func(tx bolt.ExplicitTransaction) error {
		r, err := tx.Run(c.ctx, reading, nil)
		if err != nil {
			return err
		}
		for r.Next(c.ctx) {
			guarded = append(guarded, r.Record().Values)
		}
		_, err = r.Consume(c.ctx)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	d, err := bolt.NewDriver("bolt://"+addr, bolt.BasicAuth("neo4j", password, ""), func(c *config.Config) { c.TelemetryDisabled = true })
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close(ctx)
	direct := read(ctx, d, "neo4j", reading)
	if direct.err != nil || !reflect.DeepEqual(direct.records, guarded) {
		t.Fatalf("the guard changed what the driver read: %v\n%v\n%v", direct.err, direct.records, guarded)
	}
	t.Logf("Bolt %v through the guard: %s", direct.summary.Server().ProtocolVersion(), row)
}
