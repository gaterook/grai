package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const testBuild = "/example/desktop/dist/workspace/gaterook-core"

func buildKey(t *testing.T, st *Store, path string) string {
	t.Helper()
	key, err := st.GateRookBuildKey(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func rememberBuild(t *testing.T, st *Store, path, key string) {
	t.Helper()
	if err := st.RememberGateRookBuild(context.Background(), path, key); err != nil {
		t.Fatal(err)
	}
}

func forgetBuilds(t *testing.T, st *Store) bool {
	t.Helper()
	forgot, err := st.ForgetGateRookBuilds(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return forgot
}

func buildList(t *testing.T, st *Store) string {
	t.Helper()
	raw, err := st.GetMeta(context.Background(), gateRookBuildsMetaKey)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestGateRookBuildsKeepOneKeyPerPath(t *testing.T) {
	h, _ := memHome(t)
	st := h.open(t)
	if buildKey(t, st, testBuild) != "" || forgetBuilds(t, st) {
		t.Fatal("a new home remembers a build")
	}
	rememberBuild(t, st, testBuild, "first")
	rememberBuild(t, st, testBuild, "second")
	if got := buildKey(t, st, testBuild); got != "second" || strings.Contains(buildList(t, st), "first") {
		t.Fatalf("the earlier key stayed: %q", got)
	}
	if buildKey(t, st, testBuild+"2") != "" || buildKey(t, st, strings.ToUpper(testBuild)) != "" {
		t.Fatal("the key counts for another path")
	}
	for i := range maxGateRookBuilds {
		rememberBuild(t, st, fmt.Sprintf("/example/%d", i), "k")
	}
	var builds []gateRookBuild
	if err := json.Unmarshal([]byte(buildList(t, st)), &builds); err != nil || len(builds) != maxGateRookBuilds {
		t.Fatalf("%d builds, %v", len(builds), err)
	}
	if buildKey(t, st, testBuild) != "" || buildKey(t, st, "/example/0") != "k" {
		t.Fatal("not the oldest build went")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = h.open(t)
	if buildKey(t, st, "/example/0") != "k" || holdKind(st) != "" || len(headOf(st).Alarms) != 0 {
		t.Fatalf("after a restart: %+v", headOf(st))
	}
	for path, key := range map[string]string{"/example/0": "other", testBuild: "second", "": ""} {
		if err := st.SignInGateRookBuild(context.Background(), path, key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("sign-in of an unknown build: %v", err)
		}
	}
	if err := st.SignInGateRookBuild(context.Background(), "/example/0", "k"); err != nil {
		t.Fatal(err)
	}
	if n := countSetupChanges(t, st, "gaterook-build-sign-in"); n != 1 {
		t.Fatalf("%d audit rows for one sign-in", n)
	}
	if !forgetBuilds(t, st) || buildKey(t, st, "/example/0") != "" || forgetBuilds(t, st) {
		t.Fatal("a build stayed after it was forgotten")
	}
	// AI apps can read setup changes, so they name no path and no key.
	for _, what := range []string{"remember-gaterook-build", "gaterook-build-sign-in", "forget-gaterook-builds"} {
		row, ok := lastSetupChange(t, st, what)
		if raw, err := json.Marshal(row); !ok || err != nil || strings.Contains(string(raw), "/example") {
			t.Fatalf("audit row %s: %v %s", what, ok, raw)
		}
	}
}

func TestChangedGateRookBuildsAreUnknown(t *testing.T) {
	const other = "/example/other/desktop/dist/workspace/gaterook-core"
	list := func(builds ...gateRookBuild) string {
		raw, err := json.Marshal(builds)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	good := gateRookBuild{Path: testBuild, KeySHA256: "good"}
	for name, forged := range map[string]string{
		"changed path":   list(gateRookBuild{Path: other, KeySHA256: "good"}),
		"changed hash":   list(gateRookBuild{Path: testBuild, KeySHA256: "bad"}),
		"copied record":  list(good, gateRookBuild{Path: other, KeySHA256: "good"}),
		"not a list":     "{",
		"nothing at all": "",
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := memHome(t)
			st := h.open(t)
			rememberBuild(t, st, testBuild, "good")
			if buildList(t, st) != list(good) {
				t.Fatal("unexpected format")
			}
			rawExec(t, st, `UPDATE meta SET value = ? WHERE key = ?`, forged, gateRookBuildsMetaKey)
			for range 2 {
				if buildKey(t, st, testBuild) != "" || buildKey(t, st, other) != "" {
					t.Fatal("a changed list counts")
				}
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
				st = h.open(t)
			}
			// The next confirmed build doesn't bring forged ones along.
			rememberBuild(t, st, "/example/new", "new")
			if buildKey(t, st, "/example/new") != "new" || buildKey(t, st, testBuild) != "" || buildKey(t, st, other) != "" {
				t.Fatal("a forged build came back")
			}
		})
	}
}

// A program that also writes the digest into the head has no valid MAC for it.
func TestGateRookBuildsNeedTheHeadsMAC(t *testing.T) {
	ctx := context.Background()
	h, _ := memHome(t)
	st := h.open(t)
	rememberBuild(t, st, testBuild, "good")
	forged := strings.Replace(buildList(t, st), "good", "evil", 1)
	raw, err := st.GetMeta(ctx, integrityHeadMetaKey)
	if err != nil {
		t.Fatal(err)
	}
	head := strings.Replace(raw, headOf(st).GateRook, recordSHA([]byte(forged)), 1)
	if head == raw {
		t.Fatal("the head has no digest")
	}
	rawExec(t, st, `UPDATE meta SET value = ? WHERE key = ?`, forged, gateRookBuildsMetaKey)
	rawExec(t, st, `UPDATE meta SET value = ? WHERE key = ?`, head, integrityHeadMetaKey)
	if buildKey(t, st, testBuild) != "" {
		t.Fatal("grai.db changed what GRAI trusts while it runs")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st = h.open(t)
	if buildKey(t, st, testBuild) != "" {
		t.Fatal("a head without a valid MAC vouches for a build")
	}
}

// Forgetting must hold against a list, or a whole grai.db, from before it.
func TestForgottenGateRookBuildStaysForgotten(t *testing.T) {
	ctx := context.Background()
	h, rec := memHome(t)
	st := h.open(t)
	rememberBuild(t, st, testBuild, "good")
	old, copyPath := buildList(t, st), snapshotDB(t, st)
	if !forgetBuilds(t, st) {
		t.Fatal("nothing was remembered")
	}
	if err := st.SetMeta(ctx, gateRookBuildsMetaKey, old); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if buildKey(t, st, testBuild) != "" {
			t.Fatal("the earlier list counts again")
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		st = h.open(t)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	h.restoreDB(t, copyPath)
	st = h.open(t)
	if buildKey(t, st, testBuild) != "" {
		t.Fatal("the earlier grai.db brought the build back")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Without the outside record GRAI can't tell. It holds, trusts and
	// remembers no build, and Accept doesn't bring the earlier one back.
	h.restoreDB(t, copyPath)
	rec.set(nil)
	st = h.open(t)
	if holdKind(st) != HoldRecordMissing || buildKey(t, st, testBuild) != "" {
		t.Fatalf("hold %q", holdKind(st))
	}
	if st.RememberGateRookBuild(ctx, testBuild, "new") == nil {
		t.Fatal("remembered a build in a hold")
	}
	accept(t, st, reviewOf(t, st), nil)
	if holdKind(st) != "" || buildKey(t, st, testBuild) != "" {
		t.Fatal("Accept brought the build back")
	}
	rememberBuild(t, st, testBuild, "new")
	if buildKey(t, st, testBuild) != "new" {
		t.Fatal("no build can be remembered after Accept")
	}
}

// As long as the outside record still names the build, an older grai.db could
// bring it back. The person must learn of it, and a second try must tell the truth.
func TestForgettingGateRookBuildsNeedsTheRecord(t *testing.T) {
	ctx := context.Background()
	unsaved := func(t *testing.T, st *Store, want bool) {
		t.Helper()
		forgot, err := st.ForgetGateRookBuilds(ctx)
		if forgot != want || !errors.Is(err, ErrRecordNotSaved) || !strings.Contains(err.Error(), "the test record") {
			t.Fatalf("forgot %t, %v", forgot, err)
		}
		if buildKey(t, st, testBuild) != "" {
			t.Fatal("the build is still remembered")
		}
	}
	t.Run("failed write", func(t *testing.T) {
		h, rec := memHome(t)
		st := h.open(t)
		rememberBuild(t, st, testBuild, "good")
		rec.failStores(errors.New("keychain locked"))
		unsaved(t, st, true)
		unsaved(t, st, false)
		rec.failStores(nil)
		if forgetBuilds(t, st) || mustDecode(t, h.vault, rec.get()).GateRook != "" {
			t.Fatal("the second try didn't update the record")
		}
	})
	t.Run("paused by a hold", func(t *testing.T) {
		h, rec := memHome(t)
		st := h.open(t)
		rememberBuild(t, st, testBuild, "good")
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		rec.failLoads(errors.New("keychain locked"))
		st = h.open(t)
		if holdKind(st) != HoldRecordUnavailable || !st.integ.rec.status().Paused {
			t.Fatalf("hold %q", holdKind(st))
		}
		unsaved(t, st, true)
		rec.failLoads(nil)
		if checkIntegrity(t, st); holdKind(st) != "" {
			t.Fatalf("hold %q", holdKind(st))
		}
		if forgetBuilds(t, st) || buildKey(t, st, testBuild) != "" || mustDecode(t, h.vault, rec.get()).GateRook != "" {
			t.Fatal("the build came back with the record")
		}
	})
}
