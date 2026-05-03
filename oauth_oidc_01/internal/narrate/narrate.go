// Package narrate prints the numbered, explained steps of an auth flow.
package narrate

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
)

type Narrator struct {
	mu          sync.Mutex
	w           io.Writer
	step        int
	ShowSecrets bool // --show-secrets: print tokens in full (never the default)
	Teach       bool // --teach: print the "why" paragraphs
}

func New(w io.Writer) *Narrator { return &Narrator{w: w, Teach: true} }

// Step starts a new numbered section, e.g. "STEP 3  Build the authorization URL".
func (n *Narrator) Step(title string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.step++
	fmt.Fprintf(n.w, "\n━━ STEP %d ━━ %s\n", n.step, title)
}

// KV prints one aligned key/value line.
func (n *Narrator) KV(key string, val any) {
	n.mu.Lock()
	defer n.mu.Unlock()
	fmt.Fprintf(n.w, "   %-22s %v\n", key+":", val)
}

// Secret prints a sensitive value, redacted unless ShowSecrets is set.
func (n *Narrator) Secret(key, val string) { n.KV(key, n.Redact(val)) }

// Explain prints the teachable "why" behind the step.
func (n *Narrator) Explain(format string, args ...any) {
	if !n.Teach {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, line := range strings.Split(fmt.Sprintf(format, args...), "\n") {
		fmt.Fprintf(n.w, "   │ %s\n", line)
	}
}

func (n *Narrator) Warn(format string, args ...any) {
	n.mu.Lock()
	defer n.mu.Unlock()
	fmt.Fprintf(n.w, "   ⚠ %s\n", fmt.Sprintf(format, args...))
}

// JSON pretty-prints v (already-redacted data only!).
func (n *Narrator) JSON(label string, v any) {
	b, _ := json.MarshalIndent(v, "   ", "  ")
	n.mu.Lock()
	defer n.mu.Unlock()
	fmt.Fprintf(n.w, "   %s:\n   %s\n", label, b)
}

// Redact keeps a short prefix so learners can still recognise token types
// (gho_…, ghu_…, ya29.…, eyJ…) without leaking a usable credential.
func (n *Narrator) Redact(s string) string {
	if n.ShowSecrets || s == "" {
		return s
	}
	const keep = 8
	if len(s) <= keep {
		return strings.Repeat("•", len(s))
	}
	return fmt.Sprintf("%s…(%d chars, redacted)", s[:keep], len(s))
}
