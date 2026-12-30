//go:build darwin || linux

package daemon

import (
	"context"
	"syscall"
	"testing"
	"time"
)

// A slow moment is no reason to give up a release, and a person who stops GRAI
// right after the update gets what they asked for.
func TestHandoverToleratesABusyComputerAndAPerson(t *testing.T) {
	in := newInstallation(t, "ok")
	in.Timing.Watch = 3 * time.Second
	go func() {
		m := in.waitFor(nextVersion)
		_ = syscall.Kill(m.PID, syscall.SIGSTOP)
		time.Sleep(1500 * time.Millisecond)
		_ = syscall.Kill(m.PID, syscall.SIGCONT)
	}()
	if res, err := in.Run(t.Context()); res != HandedOver || err != nil {
		t.Fatalf("busy: %v %v", res, err)
	}
	if m := in.live(); m.Version != nextVersion {
		t.Fatalf("%+v", m)
	}

	in = newInstallation(t, "ok")
	in.Timing.Watch = 10 * time.Second
	go func() {
		in.waitFor(nextVersion)
		time.Sleep(500 * time.Millisecond)
		if _, err := Stop(context.Background(), in.Home, false); err != nil {
			t.Error(err)
		}
	}()
	if res, err := in.Run(t.Context()); res != HandedOver || err != nil || in.backs != 0 {
		t.Fatalf("stopped: %v %v", res, err)
	}
	if m := in.live(); m.Version != "" {
		t.Fatalf("started GRAI against the will of the person: %+v", m)
	}
	in.inPlace(nextVersion, true)
}
