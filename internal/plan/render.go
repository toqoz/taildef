package plan

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/toqoz/taildef/internal/tailnet"
)

// Render writes a human-readable description of the plan.
func Render(w io.Writer, p Plan) {
	for _, op := range p.Ops {
		RenderOp(w, op)
	}
	for _, n := range p.Notices {
		fmt.Fprintf(w, "note: %s\n", n)
	}
	if p.Empty() {
		fmt.Fprintln(w, "No changes. The tailnet matches the configuration.")
		return
	}
	fmt.Fprintf(w, "\n%d change(s) to apply.\n", p.Changes())
}

// RenderOp writes one operation with the values it changes.
func RenderOp(w io.Writer, op Op) {
	line := func(format string, args ...any) {
		fmt.Fprintf(w, "    "+format+"\n", args...)
	}
	switch op := op.(type) {
	case PolicyUpdate:
		fmt.Fprintf(w, "~ %s\n", op.Target())
		for _, l := range unifiedDiff(formatPolicy(op.Old), formatPolicy(op.New), 3) {
			line("%s", l)
		}
	case SettingsUpdate:
		fmt.Fprintf(w, "~ %s\n", op.Target())
		for _, c := range op.Changes {
			line("%s: %s -> %s", c.Name, c.Old, c.New)
		}
	case MagicDNSUpdate:
		fmt.Fprintf(w, "~ %s\n", op.Target())
		line("%t -> %t", op.Old, op.New)
	case NameserversUpdate:
		fmt.Fprintf(w, "~ %s\n", op.Target())
		line("%s -> %s", list(op.Old), list(op.New))
	case SearchPathsUpdate:
		fmt.Fprintf(w, "~ %s\n", op.Target())
		line("%s -> %s", list(op.Old), list(op.New))
	case SplitDNSUpdate:
		fmt.Fprintf(w, "~ %s\n", op.Target())
		for _, domain := range slices.Sorted(maps.Keys(op.Patch)) {
			old, existed := op.Old[domain]
			switch servers := op.Patch[domain]; {
			case servers == nil:
				line("- %s: %s", domain, list(old))
			case !existed:
				line("+ %s: %s", domain, list(servers))
			default:
				line("~ %s: %s -> %s", domain, list(old), list(servers))
			}
		}
	case ContactUpdate:
		fmt.Fprintf(w, "~ %s\n", op.Target())
		line("%s -> %s", quote(op.Old), quote(op.New))
	case ServicePut:
		if op.Old == nil {
			fmt.Fprintf(w, "+ %s\n", op.Target())
			line("ports: %s", list(op.New.Ports))
			line("tags: %s", list(op.New.Tags))
			line("comment: %s", quote(op.New.Comment))
			renderOwnership(w, nil)
			return
		}
		fmt.Fprintf(w, "~ %s\n", op.Target())
		if !sameSet(op.Old.Ports, op.New.Ports) {
			line("ports: %s -> %s", list(op.Old.Ports), list(op.New.Ports))
		}
		if !sameSet(op.Old.Tags, op.New.Tags) {
			line("tags: %s -> %s", list(op.Old.Tags), list(op.New.Tags))
		}
		if op.Old.Comment != op.New.Comment {
			line("comment: %s -> %s", quote(op.Old.Comment), quote(op.New.Comment))
		}
		renderOwnership(w, op.Old.Annotations)
	case ServiceDelete:
		fmt.Fprintf(w, "- %s\n", op.Target())
		line("ports: %s", list(op.Old.Ports))
		line("tags: %s", list(op.Old.Tags))
		line("comment: %s", quote(op.Old.Comment))
	default:
		fmt.Fprintf(w, "? %s\n", op.Target())
	}
}

// renderOwnership prints the ownership mark a service write adds, given the
// annotations the service had. Taking ownership is a change of its own: from
// then on, removing the service from the configuration deletes it.
func renderOwnership(w io.Writer, old map[string]string) {
	previous, had := old[tailnet.ManagedAnnotation]
	if previous == tailnet.ManagedAnnotationValue {
		return
	}
	from := "(unset)"
	if had {
		from = quote(previous)
	}
	fmt.Fprintf(w, "    %s: %s -> %s\n", tailnet.ManagedAnnotation, from, quote(tailnet.ManagedAnnotationValue))
	fmt.Fprintln(w, "      taildef deletes a service with this annotation when the file no longer declares it")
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
// context lines around each change.
func unifiedDiff(a, b string, context int) []string {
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
	return out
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
