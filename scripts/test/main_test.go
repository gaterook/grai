package main

import (
	"slices"
	"strings"
	"testing"
)

func TestListedTestsMustPass(t *testing.T) {
	log, passed := readable([]byte(`{"Action":"output","Package":"github.com/gaterook/grai/internal/a","Test":"TestGood","Output":"quiet\\n"}
{"Action":"pass","Package":"github.com/gaterook/grai/internal/a","Test":"TestGood"}
{"Action":"output","Package":"github.com/gaterook/grai/internal/a","Test":"TestSkipped","Output":"no Java\\n"}
{"Action":"skip","Package":"github.com/gaterook/grai/internal/a","Test":"TestSkipped"}
{"Action":"output","Package":"github.com/gaterook/grai/internal/b","Test":"TestBad","Output":"broken\\n"}
{"Action":"fail","Package":"github.com/gaterook/grai/internal/b","Test":"TestBad"}
{"Action":"output","Package":"github.com/gaterook/grai/internal/b","Test":"TestCutOff","Output":"panic\\n"}
✔ asks a person (1) (0.5ms)
✖ declines (2.1ms)
`))
	for _, want := range []string{"no Java", "broken", "panic", "declines"} {
		if !strings.Contains(log, want) {
			t.Errorf("the log leaves out %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, "quiet") {
		t.Errorf("the log holds the output of a test that passed:\n%s", log)
	}
	want := map[string][]string{
		"internal/a":         {"TestGood", "TestSkipped", "TestRenamed"},
		"internal/b":         {"TestBad", "TestCutOff", "TestGood"},
		"ui/test/a.test.mjs": {"asks a person (1)", "declines"},
	}
	got := missing(want, passed)
	if !slices.Equal(got, []string{"internal/a: TestRenamed", "internal/a: TestSkipped", "internal/b: TestBad", "internal/b: TestCutOff", "internal/b: TestGood", "ui/test/a.test.mjs: declines"}) {
		t.Errorf("missing: %q", got)
	}
	if got := pattern(map[string][]string{"a": {"TestB", "TestA"}, "b": {"TestA"}, "c": {"x (y)"}}); got != `^(TestA|TestB|x \(y\))$` {
		t.Errorf("pattern: %s", got)
	}
}
