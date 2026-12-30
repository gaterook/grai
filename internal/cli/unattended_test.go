package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
)

// The test executable is a development build, so nothing here may get as far as
// a download. The end-to-end test covers the rest with real releases.
func TestUnattendedUpdateRefuses(t *testing.T) {
	for _, name := range []string{"GRAI_NO_AUTO_UPDATE", "GRAI_UPDATE_URL", "GRAI_REPO", "GRAI_BASE_URL"} {
		t.Setenv(name, "")
	}
	home := t.TempDir()
	run := func(v string) (string, int) {
		var out, errOut bytes.Buffer
		code := Run(t.Context(), &App{HomeDir: home, ExePath: os.Args[0], Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut}, []string{"update", "--unattended", v})
		return errOut.String(), code
	}
	for v, want := range map[string]string{
		"99.0.0":        "This is a development build.",
		"0.0.1":         "is not a newer release",
		version.Version: "is not a newer release",
		"v99.0.0":       "is not a newer release",
		"99.0.0/../x":   "is not a newer release",
		"":              "is not a newer release",
	} {
		if out, code := run(v); code != 1 || !strings.Contains(out, want) {
			t.Errorf("%q: %d %s", v, code, out)
		}
	}
	if st, err := autoupdate.Load(home); err != nil || st.Outcome != "" {
		t.Fatalf("a refusal is no failed update: %+v %v", st, err)
	}
}

func TestAutomaticUpdatesNeedATerminal(t *testing.T) {
	home := t.TempDir()
	run := func(stdin any, args ...string) string {
		var out, errOut bytes.Buffer
		app := &App{HomeDir: home, ExePath: filepath.Join(home, "missing"), Stdout: &out, Stderr: &errOut}
		if f, ok := stdin.(*os.File); ok {
			app.Stdin = f
		} else {
			app.Stdin = strings.NewReader("y\n")
		}
		if code := Run(context.Background(), app, append([]string{"update"}, args...)); code == 0 {
			t.Fatalf("%v succeeded: %s", args, &out)
		}
		return errOut.String()
	}
	file, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for _, stdin := range []any{nil, file} {
		if out := run(stdin, "--automatic", "off"); !strings.Contains(out, "only you can change this") {
			t.Fatal(out)
		}
	}
	for _, args := range [][]string{{"--automatic", "maybe"}, {"--automatic", "off", "--apply"}, {"--automatic", "off", "extra"}} {
		if out := run(nil, args...); !strings.Contains(out, "grai update --automatic on|off") {
			t.Fatalf("%v: %s", args, out)
		}
	}
}

func TestAutomaticLine(t *testing.T) {
	for _, tc := range []struct {
		in   ops.AutomaticUpdates
		want string
	}{
		{ops.AutomaticUpdates{On: true}, "Automatic updates are on."},
		{ops.AutomaticUpdates{On: true, Text: "Updated to 1.1.0 today."}, "Automatic updates are on. Updated to 1.1.0 today."},
		{ops.AutomaticUpdates{On: true, Off: "GRAI_REPO is set."}, "GRAI does not update itself. GRAI_REPO is set."},
		{ops.AutomaticUpdates{Off: "GRAI_REPO is set."}, "Automatic updates are off."},
	} {
		if got := automaticLine(tc.in); got != tc.want {
			t.Errorf("%q, want %q", got, tc.want)
		}
	}
}

// A GRAI that an update left without a daemon says so in grai status.
func TestStatusOfAStoppedGRAINamesTheFailedUpdate(t *testing.T) {
	home := t.TempDir()
	st := autoupdate.State{}.Begin("0.0.1", version.Version, time.Now())
	st = st.Return(false, "GRAI stopped at its start. It has already converted GRAI's data, so GRAI did not go back to 0.0.1", time.Now())
	if err := autoupdate.Save(home, st); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := Run(t.Context(), &App{HomeDir: home, ExePath: os.Args[0], Stdout: &out, Stderr: &out}, []string{"status"}); code != 0 {
		t.Fatal(out.String())
	}
	if !strings.Contains(out.String(), "does not start") || !strings.Contains(out.String(), "did not go back to 0.0.1.") {
		t.Fatal(out.String())
	}
}

func TestFailureText(t *testing.T) {
	err := errors.Join(errors.New("updater: write staging binary: daemon: full"))
	if got := failureText(err); got != "write staging binary: full" {
		t.Fatal(got)
	}
	u := updater.New(updater.Options{CurrentVersion: "1.0.0", ManifestURL: "http://example.com/m.json"})
	_, err = u.ForceCheck(t.Context())
	if err == nil || strings.Contains(failureText(err), "updater:") {
		t.Fatal(failureText(err))
	}
}
