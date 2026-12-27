package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func TestMain(m *testing.M) {
	Version = "test"
	os.Exit(m.Run())
}

func run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

// golden compares got with testdata/golden/name. With -update the file is
// rewritten. On mismatch the actual output is saved next to it as name.got
// so that CI can publish it for review.
func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil || string(want) != got {
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		_ = os.WriteFile(path+".got", []byte(got), 0o644)
		t.Fatalf("output differs from %s (actual output saved as %s.got; run go test -update to accept)", path, path)
	}
}

const (
	weak   = "testdata/headers/weak.txt"
	strong = "testdata/headers/strong.txt"
)

func TestGoldenJSON(t *testing.T) {
	code, out, stderr := run(t, "", "-f", "json", "--headers-file", weak, "--headers-file", strong)
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	golden(t, "offline.json", out)
}

func TestGoldenSARIF(t *testing.T) {
	code, out, stderr := run(t, "", "--format", "sarif", "--headers-file", weak, "--headers-file", strong)
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	golden(t, "offline.sarif", out)
}

func TestGoldenText(t *testing.T) {
	code, out, _ := run(t, "", "--headers-file", weak, "--headers-file", strong)
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	golden(t, "offline.txt", out)
}

// TestSARIFStructure checks the invariants GitHub code scanning relies on,
// independently of the golden file.
func TestSARIFStructure(t *testing.T) {
	_, out, _ := run(t, "", "-f", "sarif", "--headers-file", weak)
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "secheaders" {
		t.Fatalf("bad envelope: %+v", doc)
	}
	first := doc.Runs[0]
	if len(first.Results) != 16 {
		t.Errorf("results = %d, want 16 (penalised findings only)", len(first.Results))
	}
	for _, r := range first.Results {
		if r.RuleIndex < 0 || r.RuleIndex >= len(first.Tool.Driver.Rules) || first.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex %d does not point at %s", r.RuleIndex, r.RuleID)
		}
		switch r.Level {
		case "error", "warning", "note":
		default:
			t.Errorf("invalid level %q", r.Level)
		}
		if len(r.Locations) != 1 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI != weak {
			t.Errorf("bad location for %s", r.RuleID)
		}
	}
}

func TestSARIFSideFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.sarif")
	code, out, _ := run(t, "", "--headers-file", weak, "--sarif", path)
	if code != ExitOK || !strings.Contains(out, "grade: F") {
		t.Fatalf("exit %d out %s", code, out)
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(data, []byte(`"version": "2.1.0"`)) {
		t.Fatalf("sarif file: %v %s", err, data)
	}
}

func TestMinGrade(t *testing.T) {
	tests := []struct {
		args []string
		want int
	}{
		{[]string{"--headers-file", strong, "--min-grade", "A"}, ExitOK},
		{[]string{"--headers-file", weak, "--min-grade", "F"}, ExitOK},
		{[]string{"--headers-file", weak, "--min-grade", "d"}, ExitLowGrade},
		{[]string{"--headers-file", strong, "--headers-file", weak, "--min-grade", "B"}, ExitLowGrade},
		{[]string{"--headers-file", strong, "--plain-http", "--min-grade", "B"}, ExitLowGrade},
	}
	for _, tt := range tests {
		code, _, stderr := run(t, "", tt.args...)
		if code != tt.want {
			t.Errorf("%v: exit %d, want %d (%s)", tt.args, code, tt.want, stderr)
		}
	}
}

func TestStdin(t *testing.T) {
	data, err := os.ReadFile(strong)
	if err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, string(data), "--headers-file", "-", "-f", "json")
	if code != ExitOK || !strings.Contains(out, `"target": "<stdin>"`) || !strings.Contains(out, `"grade": "A"`) {
		t.Fatalf("exit %d out %s", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"nothing", nil, "no URL or --headers-file"},
		{"format", []string{"-f", "xml", "https://example.com"}, "unknown format"},
		{"grade", []string{"--min-grade", "E", "https://example.com"}, "invalid --min-grade"},
		{"two stdin", []string{"--headers-file", "-", "--headers-file", "-"}, "only be used once"},
		{"flag", []string{"--bogus"}, "flag provided but not defined"},
		{"timeout", []string{"--timeout", "0s", "https://example.com"}, "--timeout must be positive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := run(t, "", tt.args...)
			if code != ExitError || !strings.Contains(stderr, tt.want) {
				t.Errorf("exit %d stderr %q", code, stderr)
			}
		})
	}
}

func TestTargetErrors(t *testing.T) {
	code, out, stderr := run(t, "", "-f", "json", "--headers-file", "testdata/headers/missing.txt", "--headers-file", strong)
	if code != ExitError || !strings.Contains(stderr, "missing.txt") {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	if !strings.Contains(out, `"errors"`) || !strings.Contains(out, `"grade": "A"`) {
		t.Fatalf("partial results missing: %s", out)
	}
}

func TestLiveServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Example/9.9")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()
	code, out, stderr := run(t, "", srv.URL, "--min-grade", "F", "--format", "json")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{`"plain-http"`, `"server-version"`, `"http-not-redirected"`, `"final_url": "` + srv.URL + `"`} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %s:\n%s", want, out)
		}
	}
}

func TestHelpVersion(t *testing.T) {
	if code, _, stderr := run(t, "", "-h"); code != ExitOK || !strings.Contains(stderr, "Usage: secheaders") {
		t.Errorf("help: %d %q", code, stderr)
	}
	if code, out, _ := run(t, "", "--version"); code != ExitOK || out != "secheaders test\n" {
		t.Errorf("version: %d %q", code, out)
	}
}

func TestSanitize(t *testing.T) {
	if got := sanitize("a\x1b[2Jb\n"); got != "a?[2Jb?" {
		t.Errorf("sanitize = %q", got)
	}
	if got := ruleName("csp-unsafe-inline"); got != "CspUnsafeInline" {
		t.Errorf("ruleName = %q", got)
	}
}
