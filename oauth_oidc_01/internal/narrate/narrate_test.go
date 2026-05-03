package narrate

import (
	"bytes"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	n := New(&bytes.Buffer{})
	const tok = "gho_16C7e42F292c6912E7710c838347Ae178B4a"

	got := n.Redact(tok)
	if strings.Contains(got, tok[8:]) {
		t.Fatalf("redacted value leaks the secret: %q", got)
	}
	if !strings.HasPrefix(got, "gho_16C7") {
		t.Fatalf("prefix should be kept so the token type is visible: %q", got)
	}
	if got := n.Redact("short"); got != "•••••" {
		t.Fatalf("short values must be fully masked, got %q", got)
	}
	if got := n.Redact(""); got != "" {
		t.Fatalf("empty stays empty, got %q", got)
	}

	n.ShowSecrets = true
	if got := n.Redact(tok); got != tok {
		t.Fatalf("ShowSecrets should print in full, got %q", got)
	}
}

func TestStepNumberingAndQuiet(t *testing.T) {
	var buf bytes.Buffer
	n := New(&buf)
	n.Step("one")
	n.Step("two")
	n.Teach = false
	n.Explain("hidden")
	out := buf.String()
	if !strings.Contains(out, "STEP 1") || !strings.Contains(out, "STEP 2") {
		t.Fatalf("missing step numbers:\n%s", out)
	}
	if strings.Contains(out, "hidden") {
		t.Fatalf("Explain should be silent when Teach=false:\n%s", out)
	}
}
