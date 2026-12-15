package plan

import (
	"strings"
	"testing"
	"unicode"
)

func FuzzUnifiedDiff(f *testing.F) {
	f.Add("", "")
	f.Add("a\nb\nc\n", "a\nx\nc\n")
	f.Add("a\n", "a")
	f.Add("one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\n", "one\ntwo\nthree\nfour\nFIVE\nsix\nseven\neight\nnine\nten\n")
	f.Fuzz(func(t *testing.T, a, b string) {
		lines := unifiedDiff(a, b, 3)
		if (len(lines) == 0) != (a == b) {
			t.Errorf("unifiedDiff(%q, %q) = %q; the diff must be empty exactly when both sides are equal", a, b, lines)
		}
	})
}

func FuzzVisible(f *testing.F) {
	f.Add("plain text\twith a tab")
	f.Add("\x1b[1A\x1b[2K")
	f.Add("‮​\U000e00677")
	f.Add("\xff\xfe")
	f.Fuzz(func(t *testing.T, s string) {
		out := visible(s)
		if i := strings.IndexFunc(out, func(r rune) bool {
			return (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) && r != '\t'
		}); i >= 0 {
			t.Errorf("visible(%q) = %q, which still has a control or format character at byte %d", s, out, i)
		}
		if !strings.ContainsFunc(s, isControl) && out != s {
			t.Errorf("visible(%q) = %q; text without such characters must not change", s, out)
		}
	})
}
