package kubernetes

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/localpath"
	"github.com/gaterook/grai/internal/worker"
)

// mkfifo makes a FIFO, on systems that have them (paths_unix_test.go).
var mkfifo func(path string) error

// writeFile writes data to path, making its folders.
func writeFile(t *testing.T, path, data string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// symlink makes a link, or skips the test where this user cannot.
func symlink(t *testing.T, target, path string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	return path
}

// fifo makes a FIFO at path, or returns "" where there are none.
func fifo(t *testing.T, path string) string {
	t.Helper()
	if mkfifo == nil {
		return ""
	}
	if err := mkfifo(path); err != nil {
		t.Fatal(err)
	}
	return path
}

// realPath returns path with its links resolved.
func realPath(t *testing.T, path string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// refusedAs reports whether err is what a table row wants: nil, a refusal of
// package localpath, wrapped for its public message, or a worker error.
func refusedAs(err, want error) bool {
	var refused *worker.PathError
	switch {
	case want == nil:
		return err == nil
	case errors.Is(want, localpath.ErrRefused):
		return errors.As(err, &refused) && errors.Is(err, want)
	}
	return errors.Is(err, want) && !errors.Is(err, localpath.ErrRefused)
}

// resolved runs the sign-in steps of a connection, failing the test when
// they block, as a FIFO opened for reading would.
func resolved(t *testing.T, s worker.Session, config obj) (*cluster, error) {
	t.Helper()
	cfg, err := load(gpp.ConnectionConfig{Type: "kubernetes", Env: gpp.EnvDev, Config: raw(config)})
	if err != nil {
		t.Fatal(err)
	}
	c := &cluster{config: cfg}
	done := make(chan error, 1)
	go func() { done <- c.resolve(t.Context(), s, gpp.EnvDev) }()
	select {
	case err := <-done:
		return c, err
	case <-time.After(30 * time.Second):
		t.Fatal("the sign-in blocked")
	}
	return nil, nil
}

// kubeconfigText is a kubeconfig whose user signs in as user says, with the
// given cluster fields.
func kubeconfigText(cluster, user string) string {
	return "current-context: local\ncontexts:\n- name: local\n  context: {cluster: dev, user: local}\nclusters:\n- name: dev\n  cluster: {server: 'https://k.example.test'" + cluster + "}\nusers:\n- name: local\n  user: " + user + "\n"
}

// pinned is the cluster a kubeconfig of kubeconfigText without a CA was
// confirmed for.
var pinned = obj{"serverUrl": "https://k.example.test", "caSha256": ""}

type pathCase struct {
	name, path string
	want       error
}

// The kubeconfig path accepts "~" and full local paths, links to local
// files, and second names: the sensitive roots do not apply, because
// ~/.kube is one. It refuses other forms before any access, and it never
// opens a file that is not regular.
func TestKubeconfigPathChokePoint(t *testing.T) {
	user, data := realPath(t, t.TempDir()), realPath(t, t.TempDir())
	s := worker.Session{UserHome: user}
	config := kubeconfigText("", "{token: sample}")
	home := writeFile(t, filepath.Join(user, ".kube", "config"), config)
	full := writeFile(t, filepath.Join(data, "config"), config)
	if err := os.Link(full, filepath.Join(data, "alias")); err != nil {
		t.Fatal(err)
	}
	large := writeFile(t, filepath.Join(data, "large"), config+"#"+strings.Repeat("x", 2<<20))
	cases := []pathCase{
		{"the default in the user's home", "~/.kube/config", nil},
		{"the user's home itself", home, nil},
		{"a full path", full, nil},
		{"a second name", filepath.Join(data, "alias"), nil},
		{"a relative path", "config", localpath.ErrPathForm},
		{"another user's home", "~nobody/.kube/config", localpath.ErrPathForm},
		{"a network path", "//server/share/config", localpath.ErrRefused},
		{"a missing file", filepath.Join(data, "missing"), invalid},
		{"a folder", data, invalid},
		{"a large file", large, invalid},
	}
	if p := fifo(t, filepath.Join(data, "pipe")); p != "" {
		cases = append(cases, pathCase{"a FIFO", p, invalid})
	}
	check := func(c pathCase) {
		t.Helper()
		got, err := resolved(t, s, obj{"auth": "kubeconfig-file", "kubeconfigPath": c.path, "context": "local", "pinnedCluster": pinned})
		if !refusedAs(err, c.want) {
			t.Errorf("%s (%s): %v, want %v", c.name, c.path, err, c.want)
			return
		}
		if c.want == nil && got.token != "sample" {
			t.Errorf("%s: token %q", c.name, got.token)
		}
		// The connection test shows the refusal's own text.
		if c.want != nil {
			conn := gpp.ConnectionConfig{Type: "kubernetes", Env: gpp.EnvDev, Config: raw(obj{"auth": "kubeconfig-file", "kubeconfigPath": c.path, "context": "local"})}
			r := test(t.Context(), s, gpp.TestParams{Connection: conn})
			if r.OK || r.NeedsConfirmation != nil || r.Error == nil || r.Error.Message != err.Error() {
				t.Errorf("%s: connection test %+v %+v", c.name, r, r.Error)
			}
		}
	}
	for _, c := range cases {
		check(c)
	}
	symlink(t, filepath.Join(data, "loop-b"), filepath.Join(data, "loop-a"))
	symlink(t, filepath.Join(data, "loop-a"), filepath.Join(data, "loop-b"))
	for _, c := range []pathCase{
		{"a link to a kubeconfig", symlink(t, full, filepath.Join(data, "link")), nil},
		{"a link to a network path", symlink(t, "//server/share/config", filepath.Join(data, "share")), localpath.ErrRefused},
		{"a link loop", filepath.Join(data, "loop-a"), localpath.ErrLink},
	} {
		check(c)
	}
}

// Files that a kubeconfig names are read by the same rules: relative to the
// kubeconfig's folder, local only, regular only.
func TestKubeconfigFilesChokePoint(t *testing.T) {
	data := realPath(t, t.TempDir())
	s := worker.Session{UserHome: realPath(t, t.TempDir())}
	writeFile(t, filepath.Join(data, "token"), "from-file")
	other := writeFile(t, filepath.Join(t.TempDir(), "token"), "from-a-link")
	cases := []pathCase{
		{"a name beside the kubeconfig", "token", nil},
		{"a full path", filepath.Join(data, "token"), nil},
		{"a network path", "//server/share/token", localpath.ErrRefused},
		{"a missing file", "missing", invalid},
		{"a folder", data, invalid},
	}
	if p := fifo(t, filepath.Join(data, "pipe")); p != "" {
		cases = append(cases, pathCase{"a FIFO", p, invalid})
	}
	check := func(c pathCase, want string) {
		t.Helper()
		for _, field := range []string{"tokenFile", "client-certificate", "client-key"} {
			user := "{tokenFile: '" + c.path + "'}"
			if field != "tokenFile" {
				user = "{token: sample, " + field + ": '" + c.path + "'}"
			}
			config := writeFile(t, filepath.Join(data, "config"), kubeconfigText("", user))
			got, err := resolved(t, s, obj{"auth": "kubeconfig-file", "kubeconfigPath": config, "context": "local", "pinnedCluster": pinned})
			if !refusedAs(err, c.want) {
				t.Errorf("%s as %s (%s): %v, want %v", c.name, field, c.path, err, c.want)
				continue
			}
			value := map[string]string{"tokenFile": got.token, "client-certificate": got.cert, "client-key": got.key}[field]
			if c.want == nil && value != want {
				t.Errorf("%s as %s: read %q", c.name, field, value)
			}
		}
		// The CA comes before the confirmation of the cluster: a refused CA
		// path is never shown for confirmation.
		config := writeFile(t, filepath.Join(data, "config"), kubeconfigText(", certificate-authority: '"+c.path+"'", "{token: sample}"))
		got, err := resolved(t, s, obj{"auth": "kubeconfig-file", "kubeconfigPath": config, "context": "local"})
		if c.want == nil {
			var shown struct{ CASHA256 string }
			if got.confirmation == nil || json.Unmarshal(got.confirmation.Data, &shown) != nil || shown.CASHA256 != hash([]byte(want)) {
				t.Errorf("%s as the CA: %v %+v", c.name, err, got.confirmation)
			}
		} else if !refusedAs(err, c.want) || got.confirmation != nil {
			t.Errorf("%s as the CA: %v %+v, want %v", c.name, err, got.confirmation, c.want)
		}
	}
	for _, c := range cases {
		check(c, "from-file")
	}
	symlink(t, other, filepath.Join(data, "link"))
	symlink(t, "//server/share/token", filepath.Join(data, "share"))
	for _, c := range []pathCase{
		{"a link to a file", "link", nil},
		{"a link to a network path", "share", localpath.ErrRefused},
	} {
		check(c, "from-a-link")
	}
}

// The credential program of a kubeconfig: a network path is refused before
// the person is asked to trust it; a trusted path runs only if it leads to
// a local file, and the file it leads to is the one that runs.
func TestExecPluginPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("runs a shell script")
	}
	data := realPath(t, t.TempDir())
	s := worker.Session{UserHome: realPath(t, t.TempDir())}
	// The program answers with the path it was started from as its token.
	script := writeFile(t, filepath.Join(data, "programs", "login.sh"), "#!/bin/sh\nprintf '{\"apiVersion\":\"client.authentication.k8s.io/v1\",\"kind\":\"ExecCredential\",\"status\":{\"token\":\"%s\"}}' \"$0\"\n")
	if err := os.Chmod(script, 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(command string, trusted string) (*cluster, error) {
		t.Helper()
		user := `{exec: {apiVersion: client.authentication.k8s.io/v1, command: '` + command + `'}}`
		config := writeFile(t, filepath.Join(data, "config"), kubeconfigText("", user))
		settings := obj{"auth": "kubeconfig-file", "kubeconfigPath": config, "context": "local", "pinnedCluster": pinned}
		if trusted != "" {
			settings["allowExecPlugin"], settings["trustedExec"] = true, trusted
		}
		return resolved(t, s, settings)
	}
	// trust asks for the confirmation of command and runs it trusted.
	trust := func(command string) (*cluster, error) {
		t.Helper()
		asked, err := run(command, "")
		if err != denied || asked.confirmation == nil || asked.confirmation.Kind != "exec-plugin" {
			t.Fatalf("%s: expected a confirmation, got %v %+v", command, err, asked.confirmation)
		}
		var shown struct{ Fingerprint string }
		if err := json.Unmarshal(asked.confirmation.Data, &shown); err != nil {
			t.Fatal(err)
		}
		return run(command, shown.Fingerprint)
	}
	if got, err := trust(script); err != nil || got.token != script {
		t.Fatalf("a trusted program: %v %q", err, got.token)
	}
	if got, err := trust("programs/login.sh"); err != nil || got.token != script {
		t.Fatalf("a program beside the kubeconfig: %v %q", err, got.token)
	}
	link := symlink(t, script, filepath.Join(data, "login"))
	if got, err := trust(link); err != nil || got.token != script {
		t.Fatalf("a trusted link must run the file it leads to: %v %q", err, got.token)
	}
	if got, err := trust(filepath.Join(data, "missing")); err != denied || got.token != "" {
		t.Fatalf("a missing program: %v %q", err, got.token)
	}
	for _, command := range []string{"//server/share/login"} {
		if got, err := run(command, ""); !refusedAs(err, localpath.ErrRefused) || got.confirmation != nil {
			t.Errorf("%s: %v %+v", command, err, got.confirmation)
		}
	}
	share := symlink(t, "//server/share/login", filepath.Join(data, "share"))
	if got, err := trust(share); !refusedAs(err, localpath.ErrRefused) || got.token != "" {
		t.Errorf("a trusted link to a network path: %v %q", err, got.token)
	}
}
