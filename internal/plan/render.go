package plan

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/toqoz/taildef/internal/tailnet"
)

// Render returns a human-readable description of the plan.
func (p Plan) Render() string {
	var b strings.Builder
	for _, op := range p.ops {
		op.render(&b)
	}
	for _, note := range p.notes {
		fmt.Fprintf(&b, "note: %s\n", note)
	}
	if p.Empty() {
		if len(p.notes) > 0 {
			b.WriteString("\n")
		}
		b.WriteString("No changes. The tailnet matches everything the file manages.\n")
	} else {
		fmt.Fprintf(&b, "\n%d change(s) to apply.\n", p.Changes())
	}
	return b.String()
}

// Each operation writes itself as a header line and the values it changes.

func header(w *strings.Builder, mark string, op op) {
	fmt.Fprintf(w, "%s %s\n", mark, visible(op.target()))
}

func line(w *strings.Builder, format string, args ...any) {
	fmt.Fprintf(w, "    %s\n", visible(fmt.Sprintf(format, args...)))
}

// visible replaces control and format characters with their escaped form. The values
// shown come from the tailnet and from files under review. Sent to a terminal
// as they are, escape sequences in them could hide or rewrite lines of the
// plan that someone is about to approve, and bidirectional or zero-width
// characters could make a line read differently from what it contains.
func visible(s string) string { return Visible(s) }

// Visible is visible for text outside the plan, such as an error message.
func Visible(s string) string {
	if !strings.ContainsFunc(s, isControl) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case !isControl(r):
			b.WriteRune(r)
		case r > 0xffff:
			// Eight digits, so that the escape cannot be read as a
			// four-digit one followed by a digit.
			fmt.Fprintf(&b, `\U%08x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

func isControl(r rune) bool {
	return (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) && r != '\t'
}

func (o policyUpdate) render(w *strings.Builder) {
	header(w, "~", o)
	lines, whole := unifiedDiff(formatPolicy(o.Old), formatPolicy(o.New), 3)
	if whole {
		// Without this, a small edit would look like a rewrite for no
		// stated reason.
		line(w, "note: the changed part is too large to compare line by line; it is shown as removed and added as a whole")
	}
	for _, l := range lines {
		line(w, "%s", l)
	}
}

func (o settingsUpdate) render(w *strings.Builder) {
	header(w, "~", o)
	for _, c := range o.Changes {
		line(w, "%s: %s -> %s", c.Name, c.Old, c.New)
	}
}

func (o magicDNSUpdate) render(w *strings.Builder) {
	header(w, "~", o)
	line(w, "%t -> %t", o.Old, o.New)
}

func (o nameserversUpdate) render(w *strings.Builder) {
	header(w, "~", o)
	line(w, "%s -> %s", list(o.Old), list(o.New))
}

func (o searchPathsUpdate) render(w *strings.Builder) {
	header(w, "~", o)
	line(w, "%s -> %s", list(o.Old), list(o.New))
}

func (o splitDNSUpdate) render(w *strings.Builder) {
	header(w, "~", o)
	for _, domain := range slices.Sorted(maps.Keys(o.Patch)) {
		old, existed := o.Old[domain]
		switch servers := o.Patch[domain]; {
		case servers == nil:
			line(w, "- %s: %s (not declared)", domain, list(old))
		case !existed:
			line(w, "+ %s: %s", domain, list(servers))
		default:
			line(w, "~ %s: %s -> %s", domain, list(old), list(servers))
		}
	}
}

func (o contactUpdate) render(w *strings.Builder) {
	header(w, "~", o)
	line(w, "%s -> %s", quote(o.Old), quote(o.New))
}

func (o servicePut) render(w *strings.Builder) {
	if o.Old == nil {
		// Only what the service gets. An empty list or an empty comment
		// would read as something the file asks for.
		header(w, "+", o)
		if len(o.New.Ports) > 0 {
			line(w, "ports: %s", list(o.New.Ports))
		}
		if len(o.New.Tags) > 0 {
			line(w, "tags: %s", list(o.New.Tags))
		}
		if o.New.Comment != "" {
			line(w, "comment: %s", quote(o.New.Comment))
		}
		return
	}
	header(w, "~", o)
	if !tailnet.SameSet(o.Old.Ports, o.New.Ports) {
		line(w, "ports: %s -> %s", list(o.Old.Ports), list(o.New.Ports))
	}
	if !tailnet.SameSet(o.Old.Tags, o.New.Tags) {
		line(w, "tags: %s -> %s", list(o.Old.Tags), list(o.New.Tags))
	}
	if o.Old.Comment != o.New.Comment {
		line(w, "comment: %s -> %s", quote(o.Old.Comment), quote(o.New.Comment))
	}
}

func (o serviceDelete) render(w *strings.Builder) {
	fmt.Fprintf(w, "- %s (not declared)\n", visible(o.target()))
	line(w, "ports: %s", list(o.Old.Ports))
	line(w, "tags: %s", list(o.Old.Tags))
	line(w, "comment: %s", quote(o.Old.Comment))
}

func list(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// maxDiffCells bounds the memory of the alignment table in unifiedDiff.
const maxDiffCells = 4 << 20

// unifiedDiff returns the line diff of a and b with the given number of
// context lines around each change. whole reports that the changed part was
// too large to align, and is shown as removed and added as a whole.
func unifiedDiff(a, b string, context int) (lines []string, whole bool) {
	x, y := splitLines(a), splitLines(b)

	// The table below needs len(x)*len(y) cells. Lines shared at both ends
	// are set aside first, which leaves only the changed region in the
	// usual case of a small edit to a large file.
	prefix := 0
	for prefix < len(x) && prefix < len(y) && x[prefix] == y[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(x)-prefix && suffix < len(y)-prefix && x[len(x)-1-suffix] == y[len(y)-1-suffix] {
		suffix++
	}
	head, tail := x[:prefix], x[len(x)-suffix:]
	x, y = x[prefix:len(x)-suffix], y[prefix:len(y)-suffix]

	type edit struct {
		kind byte // ' ', '-', '+'
		text string
	}
	var edits []edit
	for _, l := range head {
		edits = append(edits, edit{' ', l})
	}
	if len(x)*len(y) > maxDiffCells {
		// Too large to align: show the region as replaced as a whole.
		whole = true
		for _, l := range x {
			edits = append(edits, edit{'-', l})
		}
		for _, l := range y {
			edits = append(edits, edit{'+', l})
		}
		x, y = nil, nil
	}

	// Longest common subsequence table, filled from the end so that the
	// walk below runs forward.
	lcs := make([][]int, len(x)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(y)+1)
	}
	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}

	i, j := 0, 0
	for i < len(x) || j < len(y) {
		switch {
		case i < len(x) && j < len(y) && x[i] == y[j]:
			edits = append(edits, edit{' ', x[i]})
			i++
			j++
		case j == len(y) || (i < len(x) && lcs[i+1][j] >= lcs[i][j+1]):
			edits = append(edits, edit{'-', x[i]})
			i++
		default:
			edits = append(edits, edit{'+', y[j]})
			j++
		}
	}

	for _, l := range tail {
		edits = append(edits, edit{' ', l})
	}

	// Keep only the lines within reach of a change.
	keep := make([]bool, len(edits))
	for k, e := range edits {
		if e.kind == ' ' {
			continue
		}
		for n := max(0, k-context); n <= min(len(edits)-1, k+context); n++ {
			keep[n] = true
		}
	}
	// Each run of kept lines starts with the line numbers it begins at in
	// the old and the new text, since identical lines can occur in several
	// places and the surrounding context does not always tell them apart.
	var out []string
	oldLine, newLine := 1, 1
	inHunk := false
	for k, e := range edits {
		if keep[k] {
			if !inHunk {
				out = append(out, fmt.Sprintf("@@ -%d +%d @@", oldLine, newLine))
			}
			text, terminated := strings.CutSuffix(e.text, "\n")
			if !terminated {
				text += "  <- no newline at end of file"
			}
			out = append(out, string(e.kind)+" "+text)
		}
		inHunk = keep[k]
		if e.kind != '+' {
			oldLine++
		}
		if e.kind != '-' {
			newLine++
		}
	}
	return out, whole
}

// splitLines splits s into lines that keep their newline, so that a last
// line without one differs from the same line with one.
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.SplitAfter(s, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}
