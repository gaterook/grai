//go:build windows

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestMCPBWindowsBinDir(t *testing.T) {
	home := t.TempDir()
	local := filepath.Join(home, "Test User", "Local AppData")
	t.Setenv("LOCALAPPDATA", local+`\`)
	if got, err := mcpbBinDir(home); err != nil || got != filepath.Join(local, "grai", "bin") {
		t.Fatalf("LOCALAPPDATA directory = %q, %v", got, err)
	}
	t.Setenv("LOCALAPPDATA", "")
	if got, err := mcpbBinDir(home); err != nil || got != filepath.Join(home, ".local", "bin") {
		t.Fatalf("fallback directory = %q, %v", got, err)
	}
	for _, invalid := range []string{`relative`, `C:relative`, `C:\`, `C:\a\..\b`, `C:\%PATH%`, `\\server\share`, `C:\a;C:\b`, `C:\a"b`, "C:\\a\nb"} {
		t.Setenv("LOCALAPPDATA", invalid)
		if _, err := mcpbBinDir(home); err == nil {
			t.Errorf("accepted invalid LOCALAPPDATA %q", invalid)
		}
	}
}

func TestMCPBWindowsBinDirRejectsLinkedOrInvalidParent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("LOCALAPPDATA", home)
	parent := filepath.Join(home, "grai")
	if err := os.WriteFile(parent, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := mcpbBinDir(home); err == nil {
		t.Fatal("accepted a non-directory parent")
	}
	if err := os.Remove(parent); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, parent); err != nil {
		t.Skipf("directory symlinks unavailable: %v", err)
	}
	if _, err := mcpbBinDir(home); err == nil {
		t.Fatal("accepted a linked parent")
	}
}

type fakeMCPBPathKey struct {
	value             string
	kind              uint32
	readErr, writeErr error
	writes            int
}

func (k *fakeMCPBPathKey) GetStringValue(name string) (string, uint32, error) {
	if name != "Path" {
		return "", 0, errors.New("unexpected registry read")
	}
	return k.value, k.kind, k.readErr
}

func (k *fakeMCPBPathKey) SetStringValue(name, value string) error {
	return k.set(name, value, registry.SZ)
}

func (k *fakeMCPBPathKey) SetExpandStringValue(name, value string) error {
	return k.set(name, value, registry.EXPAND_SZ)
}

func (k *fakeMCPBPathKey) set(name, value string, kind uint32) error {
	k.writes++
	if name != "Path" {
		return errors.New("unexpected registry write")
	}
	if k.writeErr != nil {
		return k.writeErr
	}
	k.value, k.kind, k.readErr = value, kind, nil
	return nil
}

func TestMCPBWindowsUserPath(t *testing.T) {
	const local = `C:\Users\Test User\AppData\Local`
	const dir = local + `\grai\bin`
	t.Setenv("LOCALAPPDATA", local)
	for _, tc := range []struct {
		name, before, after string
		kind                uint32
	}{
		{"missing", "", dir, registry.NONE},
		{"empty", "", dir, registry.EXPAND_SZ},
		{"keep formatting", `"C:\One;Two";;D:\Tools `, `"C:\One;Two";;D:\Tools ;` + dir, registry.SZ},
		{"trailing separator", `C:\Tools;`, `C:\Tools;` + dir, registry.SZ},
		{"preserve variables", `%LOCALAPPDATA%\Tools;D:\A B`, `%LOCALAPPDATA%\Tools;D:\A B;` + dir, registry.EXPAND_SZ},
		{"literal variables", `%LOCALAPPDATA%\grai\bin`, `%LOCALAPPDATA%\grai\bin;` + dir, registry.SZ},
		{"different directory", dir + "2", dir + "2;" + dir, registry.SZ},
		{"expanded duplicate", `%localappdata%\GRAI\bin\;D:\Tools`, `%localappdata%\GRAI\bin\;D:\Tools`, registry.EXPAND_SZ},
		{"quoted duplicate", `D:\Tools; "c:/users/Test User/AppData/Local/Grai/Bin/" `, `D:\Tools; "c:/users/Test User/AppData/Local/Grai/Bin/" `, registry.SZ},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := &fakeMCPBPathKey{value: tc.before, kind: tc.kind}
			wantKind := tc.kind
			if tc.kind == registry.NONE {
				key.readErr, wantKind = registry.ErrNotExist, registry.SZ
			}
			for i := 0; i < 2; i++ {
				changed, err := appendMCPBPath(key, dir)
				if err != nil || changed != (i == 0 && tc.before != tc.after) {
					t.Fatalf("call %d changed = %v, error = %v", i, changed, err)
				}
			}
			wantWrites := 0
			if tc.before != tc.after {
				wantWrites = 1
			}
			if key.value != tc.after || key.kind != wantKind || key.writes != wantWrites {
				t.Fatalf("got %+v, want %q type %d, %d writes", key, tc.after, wantKind, wantWrites)
			}
		})
	}
}

func TestMCPBWindowsPathFailure(t *testing.T) {
	denied := errors.New("access denied")
	for _, key := range []*fakeMCPBPathKey{
		{kind: registry.SZ, readErr: denied},
		{kind: registry.MULTI_SZ},
		{kind: registry.EXPAND_SZ, writeErr: denied},
	} {
		key.value = `C:\Other`
		changed, err := appendMCPBPath(key, `C:\Test\grai\bin`)
		if err == nil || changed || key.value != `C:\Other` || (key.writeErr == nil && key.writes != 0) {
			t.Fatalf("invalid registry update %+v, changed = %v, error = %v", key, changed, err)
		}
	}
}
