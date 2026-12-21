package ops

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/gaterook/grai/internal/approval"
	"github.com/gaterook/grai/internal/gpp"
	"github.com/gaterook/grai/internal/platform"
	"github.com/gaterook/grai/internal/store"
	"github.com/gaterook/grai/internal/vault"
)

// lockTestInstance is a holder instance id of the form the daemon writes.
const lockTestInstance = "00112233445566778899aabbccddeeff"

// openLocked opens an engine with cfg and closes it when the test ends.
func openLocked(t *testing.T, cfg Config) *Engine {
	t.Helper()
	cfg.DisableSandbox = true
	eng, err := Open(cfg)
	if err != nil {
		t.Fatalf("open (read-only %v, role %q): %v", cfg.ReadOnly, cfg.Role, err)
	}
	t.Cleanup(func() { _ = eng.Close(context.Background()) })
	return eng
}

// holdHome takes the engine lock of home the way another GRAI process does.
func holdHome(t *testing.T, home, role string) *platform.EngineLock {
	t.Helper()
	lock, err := platform.AcquireEngineLock(context.Background(), home, platform.EngineLockOptions{Instance: lockTestInstance, Role: role})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Close() })
	return lock
}

// homeFiles describes every entry under home by its path: the mode of a
// directory, and the mode, size, modification time and SHA-256 of a file.
func homeFiles(t *testing.T, home string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(home, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(home, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			out[rel+"/"] = info.Mode().String()
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		out[rel] = fmt.Sprintf("%s %d %d %s", info.Mode(), info.Size(), info.ModTime().UnixNano(), hex.EncodeToString(sum[:]))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func homeChanges(before, after map[string]string) []string {
	var out []string
	for p, was := range before {
		now, ok := after[p]
		switch {
		case !ok:
			out = append(out, "removed "+p)
		case now != was:
			out = append(out, "changed "+p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			out = append(out, "added "+p)
		}
	}
	sort.Strings(out)
	return out
}

// seedHome leaves a home that an engine opened, wrote to and closed: a client
// grant, its setup change and the outside record.
func seedHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	eng, err := Open(Config{HomeDir: home, DisableSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.EnsureClientGrant(context.Background(), "Codex", ""); err != nil {
		t.Fatal(err)
	}
	if err := eng.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	return home
}

// wantHomeInUse checks that err is the person's message that names this
// process, in role, as the holder of home.
func wantHomeInUse(t *testing.T, err error, home, role string) {
	t.Helper()
	var inUse *platform.HomeInUseError
	if !errors.As(err, &inUse) || !errors.Is(err, platform.ErrHomeInUse) {
		t.Fatalf("open of a home in use: %v", err)
	}
	if inUse.PID != os.Getpid() || inUse.Role != role || inUse.Home != home {
		t.Fatalf("holder: %+v", inUse)
	}
	want := fmt.Sprintf("GRAI's home %s is in use by GRAI process %d (%s). Wait for it to stop or run grai stop.", home, os.Getpid(), role)
	if err.Error() != want {
		t.Fatalf("message %q, want the person's message %q", err.Error(), want)
	}
}

func TestOpenRefusesAHomeInUseAndNamesTheHolder(t *testing.T) {
	home := t.TempDir()
	first, err := Open(Config{HomeDir: home, DisableSandbox: true, Role: "daemon", Instance: lockTestInstance})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close(context.Background())
	if err := first.CheckEngineLock(); err != nil {
		t.Fatalf("holder's lock: %v", err)
	}
	if first.HomeInUse() != nil {
		t.Fatal("the holder reports its home in use")
	}
	holder, held, err := platform.EngineLockHolder(home)
	if err != nil || !held || holder.PID != os.Getpid() || holder.Role != "daemon" || holder.Instance != lockTestInstance {
		t.Fatalf("lock record: %+v held=%v err=%v", holder, held, err)
	}

	busy := 0
	second, err := Open(Config{HomeDir: home, DisableSandbox: true, Role: "cli", OnHomeBusy: func(platform.LockHolder) { busy++ }})
	if err == nil {
		_ = second.Close(context.Background())
		t.Fatal("a second engine opened a home in use")
	}
	wantHomeInUse(t, err, home, "daemon")
	if busy != 0 {
		t.Fatal("an open with wait 0 waited")
	}
	if err := first.CheckEngineLock(); err != nil {
		t.Fatalf("the refused open touched the holder's lock: %v", err)
	}

	if err := first.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, held, _ := platform.EngineLockHolder(home); held {
		t.Fatal("Close kept the lock")
	}
	third := openLocked(t, Config{HomeDir: home})
	if err := third.CheckEngineLock(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenWaitsForTheHomeLock(t *testing.T) {
	home := t.TempDir()
	first, err := Open(Config{HomeDir: home, DisableSandbox: true, Role: "doctor"})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close(context.Background())

	// A wait that ends with its context gives the holder and the context's error.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err = OpenContext(ctx, Config{HomeDir: home, DisableSandbox: true, HomeLockWait: 5 * time.Second})
	if !errors.Is(err, platform.ErrHomeInUse) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("open whose context ended: %v", err)
	}

	var seen []platform.LockHolder
	second := openLocked(t, Config{HomeDir: home, Role: "daemon", HomeLockWait: time.Minute, OnHomeBusy: func(h platform.LockHolder) {
		seen = append(seen, h)
		// The holder stops while the open waits.
		_ = first.Close(context.Background())
	}})
	if len(seen) != 1 || seen[0].PID != os.Getpid() || seen[0].Role != "doctor" {
		t.Fatalf("OnHomeBusy: %+v", seen)
	}
	holder, held, _ := platform.EngineLockHolder(home)
	if !held || holder.Role != "daemon" {
		t.Fatalf("lock after the wait: %+v held=%v", holder, held)
	}
	if err := second.CheckEngineLock(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenTakesTheLockBeforeTheVault(t *testing.T) {
	// A fresh home: an open that gets no lock creates neither vault nor grai.db.
	home := t.TempDir()
	holdHome(t, home, "daemon")
	_, err := Open(Config{HomeDir: home, DisableSandbox: true})
	wantHomeInUse(t, err, home, "daemon")
	for _, name := range []string{"vault", "grai.db"} {
		if _, err := os.Lstat(filepath.Join(home, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s after an open without the lock: %v", name, err)
		}
	}

	// A home in use: such an open changes nothing in it.
	home = seedHome(t)
	holdHome(t, home, "daemon")
	before := homeFiles(t, home)
	_, err = Open(Config{HomeDir: home, DisableSandbox: true})
	wantHomeInUse(t, err, home, "daemon")
	if changes := homeChanges(before, homeFiles(t, home)); len(changes) > 0 {
		t.Fatalf("an open without the lock changed the home: %v", changes)
	}
}

func TestReadOnlyOpenOfAHomeInUseWritesNothing(t *testing.T) {
	ctx := context.Background()
	home := seedHome(t)
	holder := openLocked(t, Config{HomeDir: home, Role: "daemon", Instance: lockTestInstance})

	// visit opens the home read-only beside the holder, reads it as the doctor
	// does and closes it again.
	visit := func() {
		t.Helper()
		busy := 0
		ro, err := Open(Config{HomeDir: home, DisableSandbox: true, ReadOnly: true, Role: "doctor", HomeLockWait: 2 * time.Second, OnHomeBusy: func(platform.LockHolder) { busy++ }})
		if err != nil {
			t.Fatalf("read-only open of a home in use: %v", err)
		}
		defer ro.Close(ctx)
		if busy != 0 {
			t.Fatal("a read-only open waited for the lock")
		}
		inUse := ro.HomeInUse()
		if inUse == nil || inUse.PID != os.Getpid() || inUse.Role != "daemon" || inUse.Home != home {
			t.Fatalf("HomeInUse: %+v", inUse)
		}
		if err := ro.CheckEngineLock(); !errors.Is(err, ErrNoEngineLock) {
			t.Fatalf("CheckEngineLock without the lock: %v", err)
		}
		if st := ro.Store().IntegrityStatus(); !st.ReadOnly || st.NotProtected {
			t.Fatalf("integrity status: %+v", st)
		}
		if grants, err := ro.Store().ListClientGrants(ctx, store.DefaultEndpointID); err != nil || len(grants) == 0 {
			t.Fatalf("grants read read-only: %d %v", len(grants), err)
		}
		if _, err := ro.Doctor(ctx); err != nil {
			t.Fatalf("doctor on a read-only engine: %v", err)
		}
		if err := ro.Store().WithTx(ctx, func(*sql.Tx) error { return nil }); !errors.Is(err, store.ErrReadOnly) {
			t.Fatalf("a write on the read-only engine: %v", err)
		}
		if err := ro.Close(ctx); err != nil {
			t.Fatal(err)
		}
	}

	before := homeFiles(t, home)
	visit()
	if changes := homeChanges(before, homeFiles(t, home)); len(changes) > 0 {
		t.Fatalf("a read-only open changed the home: %v", changes)
	}

	// Once the holder has written, a reader records its read mark in SQLite's
	// shared-memory WAL index (grai.db-shm), so that the holder keeps the WAL
	// frames it reads. The index holds no data; every other file stays as it is.
	if _, _, err := holder.EnsureClientGrant(ctx, "Claude", ""); err != nil {
		t.Fatal(err)
	}
	before = settledHomeFiles(t, home)
	visit()
	for _, c := range homeChanges(before, homeFiles(t, home)) {
		if c != "changed grai.db-shm" {
			t.Fatalf("a read-only open changed the home: %v", c)
		}
	}
	if err := holder.CheckEngineLock(); err != nil {
		t.Fatalf("the read-only open touched the holder's lock: %v", err)
	}
}

// settledHomeFiles waits until the files of a home that an engine has open
// stop changing (its outside record is written in the background) and
// returns them.
func settledHomeFiles(t *testing.T, home string) map[string]string {
	t.Helper()
	prev := homeFiles(t, home)
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		time.Sleep(1200 * time.Millisecond)
		cur := homeFiles(t, home)
		if len(homeChanges(prev, cur)) == 0 {
			return cur
		}
		prev = cur
	}
	t.Fatal("the holder's home kept changing")
	return nil
}

func TestReadOnlyOpenOfAFreeHomeHoldsTheLockAndLeavesTheData(t *testing.T) {
	ctx := context.Background()
	home := seedHome(t)
	// An approval left running by a stop: only the engine that writes reconciles it.
	seed := openLocked(t, Config{HomeDir: home})
	id := runningApproval(t, seed)
	if err := seed.Close(ctx); err != nil {
		t.Fatal(err)
	}
	before := homeFiles(t, home)

	ro := openLocked(t, Config{HomeDir: home, ReadOnly: true, Role: "doctor"})
	if ro.HomeInUse() != nil {
		t.Fatal("a free home reported in use")
	}
	if err := ro.CheckEngineLock(); err != nil {
		t.Fatalf("the read-only engine does not hold the lock: %v", err)
	}
	_, err := Open(Config{HomeDir: home, DisableSandbox: true})
	wantHomeInUse(t, err, home, "doctor")
	if row, err := ro.Store().GetApproval(ctx, id); err != nil || row.Status != store.ApprovalStatusRunning {
		t.Fatalf("approval after a read-only open: %+v %v", row.Status, err)
	}
	if !ro.Store().IntegrityStatus().ReadOnly {
		t.Fatal("the store opened for writing")
	}
	if err := ro.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, held, _ := platform.EngineLockHolder(home); held {
		t.Fatal("Close kept the lock")
	}
	// What may differ: the lock file, which holds the reader's record while
	// it runs and is emptied again, and the empty WAL and the shared-memory
	// index that SQLite creates for any reader of a WAL database that no
	// engine has open. No data file changes.
	for _, c := range homeChanges(before, homeFiles(t, home)) {
		switch c {
		case "changed " + filepath.Join("run", "engine.lock"), "added grai.db-shm", "added grai.db-wal":
		default:
			t.Fatalf("a read-only open changed the home: %v", c)
		}
	}
	for _, name := range []string{platform.EngineLockPath(home), filepath.Join(home, "grai.db-wal")} {
		if fi, err := os.Stat(name); err == nil && fi.Size() != 0 {
			t.Fatalf("%s holds %d bytes after a read-only open", name, fi.Size())
		}
	}
}

// runningApproval leaves an approved tool call that never finished.
func runningApproval(t *testing.T, eng *Engine) string {
	t.Helper()
	ctx := context.Background()
	tk, err := eng.Approvals().RequestOrReuse(ctx, approval.NewRequest{
		Kind:          store.ApprovalKindToolCall,
		EndpointID:    store.DefaultEndpointID,
		EndpointSlug:  store.DefaultEndpointSlug,
		ClientID:      "cli_1",
		ConnectionID:  "cn_1",
		Connection:    "orders-db",
		ConfigVersion: 1,
		Env:           gpp.EnvDev,
		ToolName:      "sql_execute",
		Arguments:     json.RawMessage(`{"sql":"DELETE FROM t WHERE id=1"}`),
		Preview:       gpp.ActionPreview{Kind: "TEXT", Language: "sql", Text: "DELETE FROM t WHERE id=1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	row, err := eng.Store().GetApproval(ctx, tk.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Approvals().Decide(ctx, approval.DecideRequest{ID: row.ID, Action: approval.DecisionApprove, Via: "app", DigestPrefix: row.Digest[:8]}); err != nil {
		t.Fatal(err)
	}
	if row, err = eng.Store().GetApproval(ctx, row.ID); err != nil || row.Status != store.ApprovalStatusRunning {
		t.Fatalf("approval: %+v %v", row.Status, err)
	}
	return row.ID
}

func TestReadOnlyOpenChecksTheHomeAndNeedsAVault(t *testing.T) {
	// A home that is not owner-only is reported, not repaired.
	home := t.TempDir()
	if err := os.Chmod(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Config{HomeDir: home, DisableSandbox: true, ReadOnly: true}); !errors.Is(err, platform.ErrBadPermissions) {
		t.Fatalf("read-only open of a home open to others: %v", err)
	}
	if fi, err := os.Stat(home); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("a read-only open changed the home's mode: %v %v", fi.Mode(), err)
	}
	if _, err := os.Lstat(filepath.Join(home, "run")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a read-only open of a home open to others created run/: %v", err)
	}

	// A home without a vault: nothing to read, and nothing is created.
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Config{HomeDir: home, DisableSandbox: true, ReadOnly: true}); !errors.Is(err, vault.ErrNoVault) {
		t.Fatalf("read-only open of an empty home: %v", err)
	}
	for _, name := range []string{"vault", "grai.db"} {
		if _, err := os.Lstat(filepath.Join(home, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a read-only open created %s: %v", name, err)
		}
	}
	if _, held, _ := platform.EngineLockHolder(home); held {
		t.Fatal("a failed open kept the lock")
	}

	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := Open(Config{HomeDir: missing, DisableSandbox: true, ReadOnly: true}); err == nil {
		t.Fatal("a read-only open of a missing home succeeded")
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a read-only open created the home: %v", err)
	}
}

func TestEarlierHomeIsResealedOnlyUnderTheLock(t *testing.T) {
	ctx := context.Background()
	// An earlier release left a vault and a grai.db that GRAI has not protected.
	home := t.TempDir()
	v, err := vault.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	dbPath := filepath.Join(home, "grai.db")
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	unsealed := func(when string) {
		t.Helper()
		if fi, err := os.Stat(dbPath); err != nil || fi.Size() != 0 {
			t.Fatalf("%s: grai.db was re-sealed (%v)", when, err)
		}
	}

	lock := holdHome(t, home, "daemon")
	_, err = Open(Config{HomeDir: home, DisableSandbox: true})
	wantHomeInUse(t, err, home, "daemon")
	unsealed("open without the lock")

	ro := openLocked(t, Config{HomeDir: home, ReadOnly: true, Role: "doctor"})
	if st := ro.Store().IntegrityStatus(); !st.NotProtected || ro.HomeInUse() == nil {
		t.Fatalf("read-only open of an earlier home in use: %+v", st)
	}
	if err := ro.Close(ctx); err != nil {
		t.Fatal(err)
	}
	unsealed("read-only open of a home in use")

	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	ro = openLocked(t, Config{HomeDir: home, ReadOnly: true, Role: "doctor"})
	if st := ro.Store().IntegrityStatus(); !st.NotProtected || ro.CheckEngineLock() != nil {
		t.Fatalf("read-only open of a free earlier home: %+v", st)
	}
	if err := ro.Close(ctx); err != nil {
		t.Fatal(err)
	}
	unsealed("read-only open that held the lock")

	eng := openLocked(t, Config{HomeDir: home, Role: "daemon"})
	if st := eng.Store().IntegrityStatus(); st.NotProtected || st.ReadOnly {
		t.Fatalf("the engine that writes did not protect the home: %+v", st)
	}
	if fi, err := os.Stat(dbPath); err != nil || fi.Size() == 0 {
		t.Fatalf("grai.db after the re-seal: %v", err)
	}
	if holder, held, _ := platform.EngineLockHolder(home); !held || holder.PID != os.Getpid() || holder.Role != "daemon" {
		t.Fatalf("lock while re-sealed: %+v held=%v", holder, held)
	}
}

func TestCloseReleasesTheLockAfterStoreAndVault(t *testing.T) {
	home := t.TempDir()
	eng, err := Open(Config{HomeDir: home, DisableSandbox: true, Role: "daemon"})
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	eng.beforeUnlock = func() {
		ran = true
		if !eng.vault.Closed() {
			t.Error("the vault is open when the lock goes")
		}
		if err := eng.store.DB().PingContext(context.Background()); err == nil {
			t.Error("the store is open when the lock goes")
		}
		if _, held, _ := platform.EngineLockHolder(home); !held {
			t.Error("the lock went before the store and the vault closed")
		}
	}
	if err := eng.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Fatal("Close released no lock")
	}
	if _, held, _ := platform.EngineLockHolder(home); held {
		t.Fatal("Close kept the lock")
	}
	if b, err := os.ReadFile(platform.EngineLockPath(home)); err != nil || len(b) != 0 {
		t.Fatalf("holder record after Close: %q %v", b, err)
	}
	if err := eng.CheckEngineLock(); err == nil {
		t.Fatal("a closed engine still holds its lock")
	}
	eng.beforeUnlock = nil
	if err := eng.Close(context.Background()); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestOpenReleasesTheLockWhenItFails(t *testing.T) {
	// The vault doesn't open.
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "vault"), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Config{HomeDir: home, DisableSandbox: true}); err == nil {
		t.Fatal("open with a broken vault succeeded")
	}
	if _, held, _ := platform.EngineLockHolder(home); held {
		t.Fatal("a failed vault open kept the lock")
	}

	// grai.db doesn't open.
	home = t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "grai.db"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Config{HomeDir: home, DisableSandbox: true}); err == nil {
		t.Fatal("open with a broken grai.db succeeded")
	}
	if _, held, _ := platform.EngineLockHolder(home); held {
		t.Fatal("a failed store open kept the lock")
	}
	openLocked(t, Config{HomeDir: t.TempDir()})
}

func TestCheckEngineLockSeesAMovedLockFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		move func(path string) error
	}{
		{"removed", os.Remove},
		{"replaced", func(path string) error {
			if err := os.Rename(path, path+".old"); err != nil {
				return err
			}
			return os.WriteFile(path, nil, 0o600)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			eng := openLocked(t, Config{HomeDir: home, Role: "daemon"})
			if err := eng.CheckEngineLock(); err != nil {
				t.Fatal(err)
			}
			if err := tc.move(platform.EngineLockPath(home)); err != nil {
				t.Fatal(err)
			}
			if err := eng.CheckEngineLock(); !errors.Is(err, platform.ErrEngineLockMoved) {
				t.Fatalf("CheckEngineLock after the lock file was %s: %v", tc.name, err)
			}
		})
	}
}

func TestOpenRefusesALockFileThatIsALink(t *testing.T) {
	home := seedHome(t)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := platform.EngineLockPath(home)
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, lockPath); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	for _, readOnly := range []bool{false, true} {
		if _, err := Open(Config{HomeDir: home, DisableSandbox: true, ReadOnly: readOnly}); !errors.Is(err, platform.ErrSymlink) {
			t.Fatalf("open (read-only %v) with a linked lock file: %v", readOnly, err)
		}
	}
}
