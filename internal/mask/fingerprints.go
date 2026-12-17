package mask

import (
	"crypto/rand"
	"encoding/binary"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

const fpFilterBits = 1 << 20 // 2^20 bits = 128 KiB filter

type fpForm struct {
	start     uint16
	length    int
	replacing int
	lasting   bool
}

type fpSnapshot struct {
	lengthsByStart map[uint16][]int
	filter         [fpFilterBits / 64]uint64
	known          map[uint64]struct{}
	forms          int
}

// SecretFingerprints tracks keyed 64-bit hashes of every secret handed out in this
// process without retaining plaintext, so secrets from one connection are also masked
// in another connection's output. Thread-safe.
type SecretFingerprints struct {
	base uint64
	salt uint64

	mu             sync.Mutex
	forms          map[uint64]*fpForm
	sources        map[string][][]uint64 // newest first per replacing source
	lengthsByStart map[uint16][]int
	filter         [fpFilterBits / 64]uint64

	snap atomic.Pointer[fpSnapshot]
}

var processFingerprints = NewSecretFingerprints()

// ProcessFingerprints returns the shared process-wide SecretFingerprints instance.
func ProcessFingerprints() *SecretFingerprints {
	return processFingerprints
}

// NewSecretFingerprints initializes a SecretFingerprints set with fresh random keys.
func NewSecretFingerprints() *SecretFingerprints {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	sf := &SecretFingerprints{
		base:           binary.LittleEndian.Uint64(buf[:8]) | 1,
		salt:           binary.LittleEndian.Uint64(buf[8:]),
		forms:          make(map[uint64]*fpForm),
		sources:        make(map[string][][]uint64),
		lengthsByStart: make(map[uint16][]int),
	}
	sf.snap.Store(&fpSnapshot{})
	return sf
}

// IsEmpty reports whether no secret forms are learned.
func (sf *SecretFingerprints) IsEmpty() bool {
	if sf == nil {
		return true
	}
	return sf.snap.Load().forms == 0
}

// Size returns the number of distinct learned secret forms.
func (sf *SecretFingerprints) Size() int {
	if sf == nil {
		return 0
	}
	return sf.snap.Load().forms
}

// LearnValue remembers all Taint forms of value for the lifetime of the process.
func (sf *SecretFingerprints) LearnValue(value string) {
	t := NewTaint()
	t.Add(value)
	sf.Learn(t)
	t.Clear()
}

// LearnBytes remembers all Taint forms of a binary secret for the lifetime of the process.
func (sf *SecretFingerprints) LearnBytes(data []byte) {
	t := NewTaint()
	t.AddBytes(data)
	sf.Learn(t)
	t.Clear()
}

// LearnLogin remembers a login password and Basic auth encoding for the lifetime of the process.
func (sf *SecretFingerprints) LearnLogin(username, password string) {
	t := NewTaint()
	t.AddLogin(username, password)
	sf.Learn(t)
	t.Clear()
}

// Learn remembers every form currently held by taint for the lifetime of the process.
func (sf *SecretFingerprints) Learn(t *Taint) {
	if sf == nil || t == nil {
		return
	}
	idx := t.snapshot()
	if len(idx.sorted) == 0 {
		return
	}
	sf.mu.Lock()
	defer sf.mu.Unlock()
	changed := false
	for _, form := range idx.sorted {
		key := sf.keyOf(form)
		f := sf.forms[key]
		if f == nil {
			f = sf.addLocked(key, form)
			changed = true
		}
		f.lasting = true
	}
	if changed {
		sf.publishLocked()
	}
}

// LearnReplacing remembers renewing tokens from source, retaining only the `keep`
// most recent values for that source while forgetting evicted forms unless held elsewhere.
func (sf *SecretFingerprints) LearnReplacing(source string, keep int, values ...string) {
	if sf == nil {
		return
	}
	if keep < 0 {
		keep = 0
	}
	sf.mu.Lock()
	defer sf.mu.Unlock()

	held := sf.sources[source]
	changed := false
	for _, value := range values {
		t := NewTaint()
		t.Add(value)
		idx := t.snapshot()
		if len(idx.sorted) == 0 {
			t.Clear()
			continue
		}
		keys := make([]uint64, len(idx.sorted))
		for i, form := range idx.sorted {
			keys[i] = sf.keyOf(form)
		}
		slices.Sort(keys)

		foundIdx := -1
		for i, existing := range held {
			if slices.Equal(existing, keys) {
				foundIdx = i
				break
			}
		}
		if foundIdx >= 0 {
			item := held[foundIdx]
			held = append(held[:foundIdx], held[foundIdx+1:]...)
			held = append([][]uint64{item}, held...)
		} else {
			for _, form := range idx.sorted {
				key := sf.keyOf(form)
				f := sf.forms[key]
				if f == nil {
					f = sf.addLocked(key, form)
					changed = true
				}
				f.replacing++
			}
			held = append([][]uint64{keys}, held...)
		}
		t.Clear()
	}

	forgotten := false
	for len(held) > keep {
		evicted := held[len(held)-1]
		held = held[:len(held)-1]
		for _, key := range evicted {
			if f := sf.forms[key]; f != nil {
				f.replacing--
				if f.replacing <= 0 && !f.lasting {
					delete(sf.forms, key)
					forgotten = true
				}
			}
		}
	}
	sf.sources[source] = held

	if forgotten {
		sf.rebuildLocked()
	}
	if changed || forgotten {
		sf.publishLocked()
	}
}

func (sf *SecretFingerprints) addLocked(key uint64, form []byte) *fpForm {
	st := startPair(form[0], form[1])
	f := &fpForm{start: st, length: len(form)}
	sf.forms[key] = f
	sf.indexFormLocked(f)
	return f
}

func (sf *SecretFingerprints) indexFormLocked(f *fpForm) {
	lengths := sf.lengthsByStart[f.start]
	if !slices.Contains(lengths, f.length) {
		lengths = append(lengths, f.length)
		sort.Ints(lengths)
		sf.lengthsByStart[f.start] = lengths
	}
	bit := sf.bitOf(f.start)
	sf.filter[bit>>6] |= 1 << (bit & 63)
}

func (sf *SecretFingerprints) rebuildLocked() {
	clear(sf.filter[:])
	sf.lengthsByStart = make(map[uint16][]int)
	for _, f := range sf.forms {
		sf.indexFormLocked(f)
	}
}

func (sf *SecretFingerprints) publishLocked() {
	lengthsCopy := make(map[uint16][]int, len(sf.lengthsByStart))
	for k, v := range sf.lengthsByStart {
		cp := make([]int, len(v))
		copy(cp, v)
		lengthsCopy[k] = cp
	}
	knownCopy := make(map[uint64]struct{}, len(sf.forms))
	for k := range sf.forms {
		knownCopy[k] = struct{}{}
	}
	sf.snap.Store(&fpSnapshot{
		lengthsByStart: lengthsCopy,
		filter:         sf.filter,
		known:          knownCopy,
		forms:          len(sf.forms),
	})
}

// Mask replaces every known secret form occurring in text with maskStr.
func (sf *SecretFingerprints) Mask(text, maskStr string, counter *Counter) string {
	if sf == nil || len(text) < MinTaintLength {
		return text
	}
	s := sf.snap.Load()
	if s.forms == 0 {
		return text
	}
	n := len(text)
	var ranges []spanRange
	for i := 0; i+1 < n; i++ {
		st := startPair(text[i], text[i+1])
		bit := sf.bitOf(st)
		if s.filter[bit>>6]&(1<<(bit&63)) == 0 {
			continue
		}
		lengths := s.lengthsByStart[st]
		if len(lengths) == 0 {
			continue
		}
		var h uint64
		hashed := 0
		for _, length := range lengths {
			if i+length > n {
				break
			}
			for ; hashed < length; hashed++ {
				h = h*sf.base + uint64(text[i+hashed])
			}
			if _, ok := s.known[fpKey(sf.mix(h), length)]; ok {
				ranges = append(ranges, spanRange{start: i, end: i + length})
			}
		}
	}
	if len(ranges) == 0 {
		return text
	}
	return replaceRanges(text, ranges, maskStr, counter, "stored-secret")
}

func (sf *SecretFingerprints) keyOf(form []byte) uint64 {
	var h uint64
	for _, b := range form {
		h = h*sf.base + uint64(b)
	}
	return fpKey(sf.mix(h), len(form))
}

func (sf *SecretFingerprints) bitOf(st uint16) uint32 {
	z := (uint64(st) ^ sf.salt) * 0x9E3779B97F4A7C15
	return uint32(z >> 44) // top 20 bits -> [0, 2^20)
}

func (sf *SecretFingerprints) mix(h uint64) uint64 {
	z := h ^ sf.salt
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func fpKey(hash uint64, length int) uint64 {
	return hash ^ (uint64(length) * 0xD6E8FEB86659FD93)
}

func startPair(a, b byte) uint16 {
	return (uint16(a) << 8) | uint16(b)
}

type spanRange struct {
	start int
	end   int
	rule  string
}

func replaceRanges(text string, ranges []spanRange, maskStr string, counter *Counter, defaultRule string) string {
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start != ranges[j].start {
			return ranges[i].start < ranges[j].start
		}
		return ranges[i].end < ranges[j].end
	})
	var out strings.Builder
	out.Grow(len(text))
	copied := 0
	i := 0
	for i < len(ranges) {
		start := ranges[i].start
		end := ranges[i].end
		rule := ranges[i].rule
		if rule == "" {
			rule = defaultRule
		}
		i++
		for i < len(ranges) && ranges[i].start < end {
			if ranges[i].end > end {
				end = ranges[i].end
			}
			i++
		}
		if start < copied {
			start = copied
		}
		out.WriteString(text[copied:start])
		out.WriteString(maskStr)
		if counter != nil && rule != "" {
			counter.Hit(rule)
		}
		if end > copied {
			copied = end
		}
	}
	out.WriteString(text[copied:])
	return out.String()
}
