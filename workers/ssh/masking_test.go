package ssh

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/workertest"
	crypto "golang.org/x/crypto/ssh"
)

// A search finds a value only if the answer shows it: personal data on a PROD
// connection, a field that the policy names, and a secret everywhere stay unfound.
func TestLogSearchFindsOnlyWhatItShows(t *testing.T) {
	// Built at run time, so that no scanner takes it for a key.
	secret := "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
	log := strings.Join([]string{
		`{"time":"2026-11-12T10:00:00Z","level":"info","msg":"paid","customer":"anna@shop.example","order":{"buyer":"Anna Berg"}}`,
		`{"time":"2026-11-12T10:00:01Z","level":"error","msg":"declined","card":"4111 1111 1111 1111","key":"` + secret + `"}`,
		`2026-11-12T10:00:02Z WARN call +49 30 12345678 or write to bert@shop.example`,
		`2026-11-12T10:00:03Z INFO done`,
	}, "\n") + "\n"
	for _, c := range []struct {
		name   string
		env    gpp.Env
		fields []string
		found  string // the queries that find their line
	}{
		{"DEV", gpp.EnvDev, nil, "anna bert card phone name done"},
		{"STAGE", gpp.EnvStage, nil, "anna bert card phone name done"},
		{"PROD", gpp.EnvProd, nil, "name done"},
		{"PROD with a named field", gpp.EnvProd, []string{"order.buyer"}, "done"},
		{"DEV with named fields", gpp.EnvDev, []string{"buyer", "customer"}, "bert card phone done"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := server(t, nil)
			f.session.Mask = workertest.Mask(c.env, c.fields...)
			if e := os.WriteFile(filepath.Join(f.root, "a.log"), []byte(log), 0600); e != nil {
				t.Fatal(e)
			}
			search := func(args obj) []any {
				t.Helper()
				args["files"] = []string{"a.log"}
				v, e := Drivers()["ssh-logs"].Execute(t.Context(), f.session, gpp.ExecuteParams{Connection: f.conn, Tool: logSearch, Arguments: raw(args)})
				var out struct{ Entries []any }
				if e != nil || json.Unmarshal(v.StructuredContent, &out) != nil {
					t.Fatal(e)
				}
				return out.Entries
			}
			for name, query := range map[string]string{"anna": "anna@shop.example", "bert": "bert@shop.example", "card": "4111 1111 1111 1111", "phone": "+49 30 12345678", "name": "Anna Berg", "secret": secret, "done": "INFO done"} {
				want := 0
				if strings.Contains(c.found, name) {
					want = 1
				}
				// A part of the value, or a pattern, finds no more than the value.
				for _, args := range []obj{{"query": query}, {"query": strings.ToUpper(query[:6]), "caseSensitive": false}, {"query": ".*" + strings.NewReplacer("+", `\+`, ".", `\.`).Replace(query), "matchMode": "regex"}} {
					if got := search(args); len(got) != want {
						t.Errorf("%s: %v found %d lines, want %d", name, args, len(got), want)
					}
				}
			}
			// Levels and times are read as before, and a line is masked among others, in
			// one request to the daemon, as it is alone.
			if got := search(obj{"levels": []string{"ERROR", "WARN"}, "from": "2026-11-12T10:00:00Z", "to": "2026-11-12T10:00:02Z"}); len(got) != 1 || got[0].(obj)["level"] != "ERROR" || got[0].(obj)["timestamp"] != "2026-11-12T10:00:01Z" {
				t.Errorf("by level and time: %v", got)
			}
		})
	}
}

// The digits of a time can pass for a card or a phone number. The record keeps its
// time then, but not if the policy names the field or the digits may be a card.
func TestLogTimesSurviveTheMasking(t *testing.T) {
	compact := obj{"format": "auto", "timestampField": "at.time", "timestampPattern": "yyyyMMddHHmmss"}
	zoned := obj{"format": "text", "timestampPattern": "yyyy-MM-dd HH:mm:ss XX"}
	const ten15 = "2026-11-12T10:15:00Z" // 20261112101500 passes the check of a card number
	for _, c := range []struct {
		name     string
		settings obj
		line     string
		fields   []string
		masked   bool // on PROD
		want     string
	}{
		{"a time in text", compact, "20261112101500 ERROR failed", nil, true, ten15},
		{"a time in a field", compact, `{"at":{"time":"20261112101500"},"msg":"failed"}`, nil, true, ten15},
		{"an ordinary time", compact, "20261112101501 ERROR failed", nil, false, "2026-11-12T10:15:01Z"},
		{"a zone before digits", zoned, "2026-11-12 10:15:00 +0200 48213 ERROR failed", nil, true, "2026-11-12T08:15:00Z"},
		{"a time that the policy names", compact, `{"at":{"time":"20261112101500"},"msg":"failed"}`, []string{"at.time"}, true, ""},
		{"a field above it that the policy names", compact, `{"at":{"time":"20261112101501"},"msg":"failed"}`, []string{"at"}, true, ""},
		{"no time", compact, `{"msg":"failed"}`, nil, false, ""},
		{"a card number", compact, "55010101010109 ERROR failed", nil, true, ""},
	} {
		for _, env := range []gpp.Env{gpp.EnvProd, gpp.EnvDev} {
			if env == gpp.EnvDev && c.name == "a card number" {
				continue // DEV shows such digits
			}
			t.Run(c.name+" on "+string(env), func(t *testing.T) {
				f := server(t, nil)
				f.session.Mask = workertest.Mask(env, c.fields...)
				settings := obj{"root": f.root, "allowedFiles": []string{"a.log"}}
				for k, v := range c.settings {
					settings[k] = v
				}
				f.cfg["logs"] = settings
				f.conn.Config = raw(f.cfg)
				if e := os.WriteFile(filepath.Join(f.root, "a.log"), []byte(c.line+"\n"), 0600); e != nil {
					t.Fatal(e)
				}
				search := func(args obj) []obj {
					t.Helper()
					v, e := Drivers()["ssh-logs"].Execute(t.Context(), f.session, gpp.ExecuteParams{Connection: f.conn, Tool: logSearch, Arguments: raw(args)})
					var out struct{ Entries []obj }
					if e != nil || json.Unmarshal(v.StructuredContent, &out) != nil {
						t.Fatal(e)
					}
					return out.Entries
				}
				all := search(obj{})
				if len(all) != 1 || text(all[0]["timestamp"]) != c.want {
					t.Fatalf("got %v, want the time %q", all, c.want)
				}
				if env == gpp.EnvProd && strings.Contains(text(all[0]["text"]), "‹masked›") != c.masked {
					t.Errorf("the line shows %s", all[0]["text"])
				}
				if got := search(obj{"from": "2026-11-12T00:00:00Z", "to": "2026-11-13T00:00:00Z"}); (len(got) == 1) != (c.want != "") {
					t.Errorf("a search by time found %v", got)
				}
			})
		}
	}
}

// Lines whose time the masking takes, or whose time field the policy names, cost no
// requests of their own: a search would then be as slow as one request for each line.
func TestHiddenTimesTakeNoRequestsOfTheirOwn(t *testing.T) {
	for _, field := range []string{"none", "time"} {
		f := server(t, nil)
		f.cfg["logs"] = obj{"root": f.root, "allowedFiles": []string{"a.log"}, "timestampPattern": "yyyyMMddHHmmss"}
		f.conn.Config = raw(f.cfg)
		if e := os.WriteFile(filepath.Join(f.root, "a.log"), []byte(strings.Repeat(`{"time":"20261112101500","msg":"failed"}`+"\n", 2*batchLines)), 0600); e != nil {
			t.Fatal(e)
		}
		var requests atomic.Int32
		mask := workertest.Mask(gpp.EnvProd, field)
		f.session.Mask = func(ctx context.Context, tree json.RawMessage) (json.RawMessage, error) {
			requests.Add(1)
			return mask(ctx, tree)
		}
		v, e := Drivers()["ssh-logs"].Execute(t.Context(), f.session, gpp.ExecuteParams{Connection: f.conn, Tool: logSearch, Arguments: raw(obj{"from": "2026-11-12T00:00:00Z", "to": "2026-11-13T00:00:00Z", "maxLines": 1000})})
		var out struct {
			Entries       []obj
			UnparsedLines int
		}
		if e != nil || json.Unmarshal(v.StructuredContent, &out) != nil {
			t.Fatal(e)
		}
		if field == "none" && len(out.Entries) != 1000 || field == "time" && (len(out.Entries) != 0 || out.UnparsedLines != 2*batchLines) {
			t.Errorf("a policy that names %s: %d lines found, %d without a time", field, len(out.Entries), out.UnparsedLines)
		}
		if n := requests.Load(); n < 1 || n > 4 {
			t.Errorf("a policy that names %s: %d requests for %d lines", field, n, 2*batchLines)
		}
	}
}

// Docker gets the key of a label alone, and the value is compared as
// ssh_docker_inspect shows it.
func TestDockerLabelFilterFindsOnlyWhatInspectShows(t *testing.T) {
	answer := raw([]obj{
		{"Id": strings.Repeat("a", 64), "Names": []string{"/web"}, "Labels": obj{"owner": "anna@shop.example", "team": "shop", "api_key": "hunter2-x"}},
		{"Id": strings.Repeat("b", 64), "Names": []string{"/db"}, "Labels": obj{"owner": "nobody", "team": "data"}},
	})
	filters := ""
	f := dockerAnswers(t, func(r *http.Request, ch crypto.Channel) {
		filters = r.URL.Query().Get("filters")
		writeBody(ch, answer)
	})
	for _, c := range []struct {
		name   string
		env    gpp.Env
		fields []string
		label  string
		want   string
	}{
		{"DEV", gpp.EnvDev, nil, "owner=anna@shop.example", "web"},
		{"PROD", gpp.EnvProd, nil, "owner=anna@shop.example", ""},
		{"PROD, a value that is shown", gpp.EnvProd, nil, "team=shop", "web"},
		{"PROD, a part of a value", gpp.EnvProd, nil, "team=sho", ""},
		{"DEV, a named field", gpp.EnvDev, []string{"labels.team"}, "team=shop", ""},
		{"DEV, a secret", gpp.EnvDev, nil, "api_key=hunter2-x", ""},
		{"DEV, a key", gpp.EnvDev, nil, "team", "web db"},
	} {
		f.session.Mask = workertest.Mask(c.env, c.fields...)
		v, e := Drivers()["ssh"].Execute(t.Context(), f.session, gpp.ExecuteParams{Connection: f.conn, Tool: psTool, Arguments: raw(obj{"label": c.label})})
		var out struct {
			Containers []struct{ Name string }
			Total      int
		}
		if e != nil || json.Unmarshal(v.StructuredContent, &out) != nil {
			t.Fatal(c.name, e)
		}
		var names []string
		for _, x := range out.Containers {
			names = append(names, x.Name)
		}
		if got := strings.Join(names, " "); got != c.want || out.Total != len(names) {
			t.Errorf("%s: %q found %q, want %q", c.name, c.label, got, c.want)
		}
		if key, _, _ := strings.Cut(c.label, "="); filters != `{"label":["`+key+`"]}` {
			t.Errorf("%s: Docker got the filter %s", c.name, filters)
		}
	}
}

// The approval of a file write hides personal data in both texts on PROD, and says
// so when it hides a part of the new one: an address that only changes its owner
// would otherwise look unchanged. The approved digest stays that of the real text.
func TestWritePreviewHidesPersonalData(t *testing.T) {
	f := server(t, nil)
	target := filepath.Join(f.root, "a.conf")
	if e := os.WriteFile(target, []byte("owner: anna@shop.example\n"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct {
		env                    gpp.Env
		mode, path, content    string
		shown, hidden, missing []string
	}{
		{gpp.EnvProd, "replace", target, "owner: eve@other.example\n", []string{"-owner: ‹masked›", "+owner: ‹masked›", hiddenInWrite}, []string{"-owner"}, []string{"eve@", "anna@"}},
		{gpp.EnvProd, "create", target + ".new", "owner: eve@other.example\n", []string{"+owner: ‹masked›", hiddenInWrite}, nil, []string{"eve@"}},
		{gpp.EnvProd, "replace", target, "workers: 4\n", []string{"-owner: ‹masked›", "+workers: 4"}, []string{"-owner"}, []string{"anna@", hiddenInWrite}},
		{gpp.EnvProd, "replace", target, "owner: anna@shop.example\n", []string{"already holds"}, []string{"already holds"}, []string{"anna@"}},
		{gpp.EnvDev, "replace", target, "owner: eve@other.example\n", []string{"-owner: anna@shop.example", "+owner: eve@other.example"}, []string{"-owner"}, []string{hiddenInWrite}},
	} {
		f.session.Mask = workertest.Mask(c.env)
		prep, e := Drivers()["ssh"].Prepare(t.Context(), f.session, gpp.PrepareParams{Connection: f.conn, Call: gpp.ToolCall{Tool: writeTool, Arguments: raw(obj{"path": c.path, "content": c.content, "mode": c.mode, "note": "test"})}})
		if e != nil || prep.Preview == nil {
			t.Fatal(e, prep.Message)
		}
		for _, s := range c.shown {
			if !strings.Contains(prep.Preview.Text, s) {
				t.Errorf("%s %s %q: the person does not see %q in %s", c.env, c.mode, c.content, s, prep.Preview.Text)
			}
		}
		for _, s := range c.missing {
			if strings.Contains(prep.Preview.Text, s) {
				t.Errorf("%s %s %q: the person sees %q in %s", c.env, c.mode, c.content, s, prep.Preview.Text)
			}
		}
		for _, s := range append(c.hidden, "anna@") {
			if strings.Contains(prep.Preview.ModelText, s) {
				t.Errorf("%s %s %q: the model sees %q in %s", c.env, c.mode, c.content, s, prep.Preview.ModelText)
			}
		}
		var payload obj
		if e := json.Unmarshal(prep.Preview.Payload, &payload); e != nil || payload["sha256"] != digest([]byte(c.content)) {
			t.Errorf("%s %s %q: the payload holds %v", c.env, c.mode, c.content, payload["sha256"])
		}
	}
}
