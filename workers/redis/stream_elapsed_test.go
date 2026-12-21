package redis

import "testing"

// A page fits to the byte at 9 ms. Reading the clock again when returning
// it would put 10 ms in the result and make encode refuse the page.
func TestStreamPageReturnsMeasuredElapsedTime(t *testing.T) {
	for _, tc := range []struct {
		name           string
		entries, limit int
	}{
		{"one", 1, 10},
		{"one with cursor", 2, 1},
		{"several", 2, 10},
		{"several with cursor", 3, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := streamFrom(smallEntries(3, tc.entries)...)
			whole, size, _, _ := streamPage(t, f, tc.limit, 4<<20, false)
			budget := int64(size + 1 - elapsedDigits(whole))

			r, ch, s := f.open(t, "redis_get", obj{"key": "x", "limit": tc.limit}, streamLimits)
			defer f.close(ch)
			s = longCursors(s, new(int))
			// A page with several entries measures the first one on its
			// own before measuring the whole page.
			ms := int64(8)
			if tc.entries > 1 && tc.limit > 1 {
				ms--
			}
			page, err := r.getWithElapsed(ch, s, r.cell(streamLimits), budget, func() int64 {
				ms++
				return ms
			})
			if err != nil {
				t.Fatal(err)
			}
			data, err := r.encode(page, budget)
			if err != nil {
				t.Fatalf("elapsed %v ms at budget %d: %v", page["elapsedMs"], budget, err)
			}
			if page["elapsedMs"] != int64(9) || int64(len(data)) != budget || page["returned"] != whole["returned"] {
				t.Fatalf("elapsed %v ms, %d of %d bytes, %v entries", page["elapsedMs"], len(data), budget, page["returned"])
			}
		})
	}
}
