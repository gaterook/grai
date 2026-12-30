package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/gaterook/grai/internal/audit"
)

// GRAI remembers the GateRook development builds that the person paired with a
// typed code: the path of each build and the SHA-256 of the key it showed. The
// list is one value in meta. The integrity head holds the digest of its exact
// bytes, so that a program that can write grai.db, but doesn't have the vault
// key, can't add or change a build, and can't put back a list from before the
// person removed it. A list that isn't the one GRAI wrote last counts as empty:
// the person is asked again.

const (
	gateRookBuildsMetaKey = "gaterook.builds.v1"
	maxGateRookBuilds     = 8
)

type gateRookBuild struct {
	Path      string `json:"path"`
	KeySHA256 string `json:"keySha256"`
}

// readGateRookBuilds returns the remembered builds, oldest first. In a hold GRAI
// can't tell which records it wrote, so it trusts none.
func readGateRookBuilds(ctx context.Context, q queryer, h integrityHead) ([]gateRookBuild, error) {
	if h.Hold != nil || h.GateRook == "" {
		return nil, nil
	}
	raw, err := readMetaBytes(ctx, q, gateRookBuildsMetaKey)
	if err != nil || recordSHA(raw) != h.GateRook {
		return nil, err
	}
	var builds []gateRookBuild
	err = json.Unmarshal(raw, &builds)
	return builds, err
}

// GateRookBuildKey returns the SHA-256 of the key remembered for the build at
// this exact path, or "" when GRAI remembers none it can verify.
func (s *Store) GateRookBuildKey(ctx context.Context, path string) (string, error) {
	key := ""
	err := s.view(ctx, func(q queryer, _ regView) error {
		builds, err := readGateRookBuilds(ctx, q, s.integ.head)
		for _, b := range builds {
			if b.Path == path {
				key = b.KeySHA256
			}
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return key, nil
}

// RememberGateRookBuild keeps one key per path. Call it only after the person
// confirmed this build. The oldest build goes when there are too many.
func (s *Store) RememberGateRookBuild(ctx context.Context, path, keySHA256 string) error {
	if path == "" || keySHA256 == "" {
		return errors.New("store: a GateRook build needs a path and the hash of its key")
	}
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		if st.head.Hold != nil {
			return errors.New("store: GRAI can't remember a GateRook build until its records are reviewed")
		}
		builds, err := readGateRookBuilds(ctx, tx, st.head)
		if err != nil {
			return err
		}
		builds = slices.DeleteFunc(builds, func(b gateRookBuild) bool { return b.Path == path })
		builds = append(builds, gateRookBuild{Path: path, KeySHA256: keySHA256})
		raw, err := json.Marshal(builds[max(0, len(builds)-maxGateRookBuilds):])
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO meta(key, value, updated_at) VALUES(?, ?, ?)
			 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
			gateRookBuildsMetaKey, string(raw), s.now().UnixMilli()); err != nil {
			return err
		}
		st.head.GateRook = recordSHA(raw)
		return s.AppendSetupChangeTx(ctx, tx, gateRookChange("remember-gaterook-build", "remembered"))
	})
}

// SignInGateRookBuild records that the build at path signs in with its
// remembered key, without a dialog. It returns ErrNotFound when GRAI doesn't
// remember that key for that path. Like a tool call, the row reaches the outside
// record in the background, so that a sign-in doesn't wait for the Keychain.
func (s *Store) SignInGateRookBuild(ctx context.Context, path, keySHA256 string) error {
	return s.WithTx(ctx, func(tx *sql.Tx) error {
		st := s.integ.cur
		builds, err := readGateRookBuilds(ctx, tx, st.head)
		if err != nil {
			return err
		}
		known := slices.ContainsFunc(builds, func(b gateRookBuild) bool {
			return b.Path == path && subtle.ConstantTimeCompare([]byte(b.KeySHA256), []byte(keySHA256)) == 1
		})
		if !known {
			return ErrNotFound
		}
		return s.appendSetupChangeStaged(ctx, tx, st, gateRookChange("gaterook-build-sign-in", "signed in"))
	})
}

// ForgetGateRookBuilds removes every remembered build and reports whether there
// was one. It only takes trust away, so it also works in a hold. A
// RecordNotSavedError means that the builds are gone from grai.db, but that a copy
// of grai.db from before could still bring them back. Calling it again tries to
// write the outside record again, also when there is no build left.
func (s *Store) ForgetGateRookBuilds(ctx context.Context) (bool, error) {
	forgot := false
	var stage *integStage
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, gateRookBuildsMetaKey); err != nil {
			return err
		}
		st := s.integ.cur
		stage = st
		st.changed, st.sync = true, true
		if st.head.GateRook == "" {
			return nil
		}
		st.head.GateRook, forgot = "", true
		return s.AppendSetupChangeTx(ctx, tx, gateRookChange("forget-gaterook-builds", "forgotten"))
	})
	if err != nil {
		return forgot && errors.Is(err, ErrRecordNotSaved), err
	}
	// A recorder that a hold paused writes nothing and reports no error.
	if rec := s.integ.rec.status(); rec.Seq < stage.head.Seq {
		return forgot, &RecordNotSavedError{Where: rec.Where, Err: errors.New("GRAI doesn't write it until its integrity problem is resolved")}
	}
	return forgot, nil
}

// gateRookChange is the audit row of a change or a sign-in. AI apps can list
// setup changes, so it names no path.
func gateRookChange(what, to string) *audit.SetupChangeRow {
	return &audit.SetupChangeRow{What: what, Subject: "GateRook development build", ChangeTo: to, ByActor: "local-user"}
}
