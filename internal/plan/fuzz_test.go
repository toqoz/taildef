package plan

import (
	"fmt"
	"strings"
	"testing"
	"unicode"

	"github.com/tailscale/hujson"
)

// FuzzUnifiedDiff checks that the diff turns a into b: every hunk starts at
// the line numbers its header gives, the lines it removes and keeps are the
// ones a has there, the lines it adds and keeps are the ones b has there, and
// the lines outside the hunks are the same on both sides.
func FuzzUnifiedDiff(f *testing.F) {
	f.Add("", "")
	f.Add("a\nb\nc\n", "a\nx\nc\n")
	f.Add("a\n", "a")
	f.Add("x\nx\nx\nx\nx\nx\nx\nx\nx\nx\n", "x\nx\nx\nx\nx\nx\nx\nx\ny\nx\n")
	f.Add("one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\n", "one\ntwo\nthree\nfour\nFIVE\nsix\nseven\neight\nnine\nten\n")
	f.Fuzz(func(t *testing.T, a, b string) {
		lines := diffLines(a, b, 3)
		if (len(lines) == 0) != (a == b) {
			t.Fatalf("unifiedDiff(%q, %q) = %q; the diff must be empty exactly when both sides are equal", a, b, lines)
		}
		// shown is how the diff prints one line of the input.
		shown := func(l string) string {
			text, terminated := strings.CutSuffix(l, "\n")
			if !terminated {
				text += "  <- no newline at end of file"
			}
			return text
		}
		x, y := splitLines(a), splitLines(b)
		i, j := 0, 0 // the next line of x and of y
		fail := func(k int, why string) {
			t.Fatalf("unifiedDiff(%q, %q) = %q; line %d: %s", a, b, lines, k, why)
		}
		for k, l := range lines {
			if strings.HasPrefix(l, "@@ ") {
				var oldLine, newLine int
				if _, err := fmt.Sscanf(l, "@@ -%d +%d @@", &oldLine, &newLine); err != nil {
					fail(k, "malformed hunk header")
				}
				// What lies between two hunks is unchanged.
				if oldLine-1 < i || newLine-1 < j || oldLine-1-i != newLine-1-j || oldLine-1 > len(x) || newLine-1 > len(y) {
					fail(k, "the hunk header does not follow the previous hunk")
				}
				for i < oldLine-1 {
					if x[i] != y[j] {
						fail(k, "a changed line is outside every hunk")
					}
					i, j = i+1, j+1
				}
				continue
			}
			if len(l) < 2 {
				fail(k, "malformed line")
			}
			kind, text := l[0], l[2:]
			if kind != '+' && (i >= len(x) || shown(x[i]) != text) {
				fail(k, "not the line of the old text at this position")
			}
			if kind != '-' && (j >= len(y) || shown(y[j]) != text) {
				fail(k, "not the line of the new text at this position")
			}
			if kind != '+' {
				i++
			}
			if kind != '-' {
				j++
			}
		}
		if len(x)-i != len(y)-j {
			t.Fatalf("unifiedDiff(%q, %q) = %q; the texts differ in length after the last hunk", a, b, lines)
		}
		for ; i < len(x); i, j = i+1, j+1 {
			if x[i] != y[j] {
				t.Fatalf("unifiedDiff(%q, %q) = %q; a changed line is after the last hunk", a, b, lines)
			}
		}
	})
}

func FuzzVisible(f *testing.F) {
	f.Add("plain text\twith a tab")
	f.Add("\x1b[1A\x1b[2K")
	f.Add("\u202e\u200b\U000e00677")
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

// FuzzPolicyKey checks that a policy file and what Tailscale stores for it
// compare as equal: the stored text is the standard format of the file, and
// formatting must not change the key. Otherwise a plan would never be empty.
func FuzzPolicyKey(f *testing.F) {
	f.Add("// note  \n{\n\t\"grants\": [],\n}\n")
	f.Add("{\r\n\t\"a\": [1, 2,],\r\n}\r\n")
	f.Add("{\n\t/* one\n\t\t\t   two */\n\t\"a\\u003eb\": /*/ x */ null,\n}")
	f.Add("[1,2, // c\n 3]")
	f.Fuzz(func(t *testing.T, src string) {
		v, err := hujson.Parse([]byte(src))
		if err != nil {
			return
		}
		v.Format()
		stored := string(v.Pack())
		if policyKey(src) != policyKey(stored) {
			t.Errorf("the key of %q differs from the key of its standard format %q:\n%q\n%q", src, stored, policyKey(src), policyKey(stored))
		}
	})
}
