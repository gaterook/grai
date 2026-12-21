package neo4j

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// zoned is a RECORD with a UTC date-time in the given zone.
func zoned(id string) []byte {
	return recordOf(build(func(p *ps) { p.st(3, 'i').int(1).int(0).str(id) }))
}

// unknownZones returns n ids that look like zones and do not load.
func unknownZones(round, n int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("Zq%d/Nowhere_%07d", round, i)
	}
	return ids
}

// TestZonesUnknown refuses 100,000 distinct ids that do not load and keeps
// none of them: the live heap stays flat from one round to the next.
func TestZonesUnknown(t *testing.T) {
	const rounds, perRound = 4, 25_000
	admitted := func() int { zones.Lock(); defer zones.Unlock(); return len(zones.ids) }
	start := admitted()
	var heaps []uint64
	for round := range rounds {
		for _, id := range unknownZones(round, perRound) {
			if admitZone([]byte(id)) {
				t.Fatalf("admitted %s", id)
			}
		}
		heaps = append(heaps, heap())
	}
	if admitted() != start {
		t.Fatalf("kept %d ids", admitted()-start)
	}
	for i, h := range heaps[1:] {
		if h > heaps[0]+256<<10 {
			t.Fatalf("the live heap grew from %d to %d bytes after round %d", heaps[0], h, i+2)
		}
	}
	t.Logf("live heap after each round of %d unknown ids: %v", perRound, heaps)
}

// TestZonesThroughCalls sends a new unknown zone in each of many calls. Each
// call fails with the zone refusal, and the live heap stays flat because the
// driver never caches the ids.
func TestZonesThroughCalls(t *testing.T) {
	const rounds, calls = 3, 20
	next := 0
	f := (&boltServer{answer: func(statement string) ([]byte, [][]byte) {
		next++
		return answering([]string{"x"}, zoned(fmt.Sprintf("Zr/Call_%07d", next)))(statement)
	}}).start(t)
	var heaps []uint64
	for range rounds {
		for range calls {
			g, _, err := lookupThrough(t, f)
			if !errors.Is(err, errZone) || !errors.Is(g.refusal(), errZone) {
				t.Fatalf("call failed with %v, refusal %v", err, g.refusal())
			}
		}
		heaps = append(heaps, heap())
	}
	for _, h := range heaps[1:] {
		if h > heaps[0]+512<<10 {
			t.Fatalf("the live heap grew across calls: %v", heaps)
		}
	}
}

// TestZonesWithoutGuard measures what the guard prevents: the driver alone
// caches every zone id it reads, for the life of the process.
func TestZonesWithoutGuard(t *testing.T) {
	const n = 20_000
	ids := unknownZones(9, n)
	values := make([][]byte, n)
	for i, id := range ids {
		values[i] = build(func(p *ps) { p.st(3, 'i').int(1).int(0).str(id) })
	}
	f := (&boltServer{answer: answering([]string{"x"}, recordOf(values...))}).start(t)
	d := f.direct(t)
	before := heap()
	out := read(t.Context(), d, "demo", "RETURN x")
	if out.err != nil || len(out.records) != 1 {
		t.Fatalf("read %v %d", out.err, len(out.records))
	}
	out = fetched{}
	d.Close(t.Context())
	after := heap()
	if after < before+n*100 {
		t.Fatalf("the driver kept %d bytes for %d unknown ids; expected its cache to grow", after-before, n)
	}
	t.Logf("without the guard the driver kept %d bytes for %d unknown zone ids (%d per id)", after-before, n, (after-before)/n)
}

func TestZonesAdmitted(t *testing.T) {
	for _, id := range []string{"Europe/Paris", "UTC", "America/Argentina/Buenos_Aires", "Etc/GMT+5", "Etc/GMT-14", "America/Port-au-Prince"} {
		if !admitZone([]byte(id)) || !admitZone([]byte(id)) {
			t.Errorf("refused %s", id)
		}
	}
	refused := []string{
		"", "Local", "Europe/./Paris", "Europe//Paris", "/Europe/Paris", "Europe/Paris/", "Europe/../Europe/Paris",
		"europe/paris", "EUROPE/PARIS", "Europe/PARIS", "posix/Europe/Paris", "right/UTC", "Posix/UTC",
		"+VERSION", "zone.tab", "Europe/Paris\x00", "Europe\\Paris", "Évry/Paris", strings.Repeat("A", maxZoneID+1),
		"Nowhere/At_All",
	}
	for _, id := range refused {
		if admitZone([]byte(id)) {
			t.Errorf("admitted %q", id)
		}
		if err := refusal(5, 4, zoned(id)); !errors.Is(err, errZone) && !errors.Is(err, errBolt) {
			t.Errorf("%q: refusal %v", id, err)
		}
	}
	// The first refusal ends the connection: the next message never passes.
	out, g, _ := run(legacy(5, 4), framed(maxChunk, zoned("Nowhere/At_All"), zoned("UTC")))
	if got, _ := messages(t, out[4:]); !errors.Is(g.refusal(), errZone) || len(got) != 0 {
		t.Fatalf("refusal %v, forwarded %d messages", g.refusal(), len(got))
	}
	// Before UTC applies, Bolt 4 names zones the same way.
	if err := refusal(4, 4, meta(msgSuccess, 0, nil), recordOf(build(func(p *ps) { p.st(3, 'f').int(1).int(0).str("Nowhere/At_All") }))); !errors.Is(err, errZone) {
		t.Fatalf("Bolt 4.4: refusal %v", err)
	}
}

func TestZonesLimit(t *testing.T) {
	zones.Lock()
	saved, savedFolds := zones.ids, zones.folds
	zones.ids, zones.folds = map[string]bool{}, map[string]bool{}
	for i := range maxZones {
		zones.ids[fmt.Sprint(i)] = true
	}
	zones.Unlock()
	defer func() {
		zones.Lock()
		zones.ids, zones.folds = saved, savedFolds
		zones.Unlock()
	}()
	if admitZone([]byte("Asia/Tokyo")) {
		t.Fatal("admitted a zone beyond the limit")
	}
	if !admitZone([]byte("0")) {
		t.Fatal("refused an admitted zone")
	}
}
