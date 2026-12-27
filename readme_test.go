package secheaders

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestREADMEScoringTable keeps the scoring table in README.md in sync with
// the rule registry, since the README is the documentation of the grade.
func TestREADMEScoringTable(t *testing.T) {
	data, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := string(data)
	for _, r := range Rules() {
		row := fmt.Sprintf("| `%s` | %s | %d |", r.ID, r.Severity, r.Penalty)
		if !strings.Contains(readme, row) {
			t.Errorf("README.md lacks scoring row starting with %q", row)
		}
	}
	if want := fmt.Sprintf("together cost at most %d", CookiePenaltyCap); !strings.Contains(readme, want) {
		t.Errorf("README.md does not document the cookie cap (%q)", want)
	}
}
