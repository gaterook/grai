package ops

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/version"
)

func TestAutomaticUpdatesSettingAndResult(t *testing.T) {
	home := t.TempDir()
	open := func() *Engine {
		t.Helper()
		e, err := Open(Config{HomeDir: home, DisableSandbox: true})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	e := open()
	ctx := t.Context()
	if got, err := e.AutomaticUpdates(ctx); err != nil || !got.On || got.Text != "" {
		t.Fatalf("a new home: %+v %v", got, err)
	}
	if _, err := e.SetAutomaticUpdates(ctx, false, "cli-user"); err != nil {
		t.Fatal(err)
	}
	st := autoupdate.State{}.Begin("0.0.1", version.Version, time.Now()).Succeed(time.Now())
	if err := autoupdate.Save(home, st); err != nil {
		t.Fatal(err)
	}
	if err := e.LogAutomaticUpdate(ctx, st); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(context.Background()); err != nil {
		t.Fatal(err)
	}

	// The next release reads the same setting.
	e = open()
	defer e.Close(context.Background())
	e.SetUpdatesOff("GRAI_REPO is set.")
	rep, err := e.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := rep.AutomaticUpdates; got == nil || got.On || got.Off != "GRAI_REPO is set." || got.Outcome != autoupdate.Updated || got.Text != "Updated to "+version.Version+" today." {
		t.Fatalf("%+v", got)
	}
	rows, err := e.Store().ListSetupChanges(ctx, 10)
	if err != nil || len(rows) != 2 || rows[0].What != "automatic-updates" || rows[1].What != "automatic-update" || rows[1].ChangeFrom != "0.0.1" || rows[1].ChangeTo != version.Version || rows[1].ByActor != "grai" {
		t.Fatalf("Activity: %+v %v", rows, err)
	}

	// The person reads both in the page.
	person, err := e.ListActivity(ctx, 10, false)
	if err != nil || len(person.Items) != 2 {
		t.Fatalf("%+v %v", person.Items, err)
	}
	// The model sees neither the setting nor the result.
	for _, item := range person.Items {
		if det, err := e.GetActivityDetail(ctx, item.Kind, item.ID); err != nil || det.Event != item.Event {
			t.Fatalf("%+v %v", det, err)
		}
		if det, err := e.GetActivityDetailForClient(ctx, "codex", item.Kind, item.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("detail for the model: %+v %v", det, err)
		}
	}
	for _, list := range []func() (ActivityReport, error){
		func() (ActivityReport, error) { return e.ListActivityForClient(ctx, "codex", 10, false) },
		func() (ActivityReport, error) { return e.ListActivityModelView(ctx, 10, false) },
	} {
		if rep, err := list(); err != nil || len(rep.Items) != 0 {
			t.Fatalf("activity for the model: %+v %v", rep.Items, err)
		}
	}
	model, err := e.ModelStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	console, err := e.ConsoleSnapshotForClient(ctx, "codex")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{model, console.Status} {
		if b, err := json.Marshal(v); err != nil || strings.Contains(string(b), "automaticUpdates") {
			t.Fatalf("%s %v", b, err)
		}
	}
}

func TestSignInCodeAndSharedCallsCountAsUse(t *testing.T) {
	e, err := Open(Config{HomeDir: t.TempDir(), DisableSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	want := func(text string) {
		t.Helper()
		if got, err := e.Busy(t.Context()); err != nil || got != text {
			t.Fatalf("%q %v, want %q", got, err, text)
		}
	}
	want("")
	now := time.Now()
	e.sharing.codeSent.Store(&now)
	want("a sign-in waits for its code")
	old := now.Add(-signInCodeWait)
	e.sharing.codeSent.Store(&old)
	want("")
	e.sharing.active.Add(1)
	want("a shared call runs")
	e.sharing.active.Add(-1)
	want("")
}
