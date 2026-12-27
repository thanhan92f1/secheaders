package secheaders

import (
	"net/http"
	"sort"
	"strings"
	"testing"
)

// good is a header set that produces no penalised findings.
func good() http.Header {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
	h.Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Embedder-Policy", "require-corp")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Add("Set-Cookie", "__Host-sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
	return h
}

func rulesOf(fs []Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Rule)
	}
	sort.Strings(out)
	return out
}

func TestGoodHeaders(t *testing.T) {
	fs, score, grade := Analyze(Input{Header: good(), HTTPS: true, HTTPRedirect: RedirectToHTTPS})
	if len(fs) != 0 || score != 100 || grade != "A" {
		t.Fatalf("findings=%v score=%d grade=%s", rulesOf(fs), score, grade)
	}
}

func TestEmptyHeaders(t *testing.T) {
	fs, score, grade := Analyze(Input{HTTPS: true})
	want := "coep-missing,coop-missing,corp-missing,csp-missing,framing-missing,hsts-missing," +
		"permissions-policy-missing,referrer-policy-missing,xcto-missing"
	if got := strings.Join(rulesOf(fs), ","); got != want {
		t.Errorf("rules = %s\nwant    %s", got, want)
	}
	// 20 + 20 + 10 + 15 + 5 + 5 + 3 = 78
	if score != 22 || grade != "F" {
		t.Errorf("score=%d grade=%s, want 22 F", score, grade)
	}
	if fs[0].Severity != High || fs[len(fs)-1].Severity != Info {
		t.Errorf("findings not sorted by severity: %+v", fs)
	}
}

// TestRules modifies one header of the good set and checks the exact
// findings it produces.
func TestRules(t *testing.T) {
	tests := []struct {
		name     string
		mutate   func(h http.Header)
		plain    bool
		redirect RedirectResult
		probe    string
		want     string // comma-separated sorted rule IDs
	}{
		{name: "plain http", plain: true, want: "plain-http"},
		{name: "http not redirected", redirect: RedirectMissing, want: "http-not-redirected"},

		{name: "hsts missing", mutate: del("Strict-Transport-Security"), want: "hsts-missing"},
		{name: "hsts max-age 0", mutate: set("Strict-Transport-Security", "max-age=0"), want: "hsts-invalid"},
		{name: "hsts no max-age", mutate: set("Strict-Transport-Security", "includeSubDomains"), want: "hsts-invalid"},
		{name: "hsts garbage max-age", mutate: set("Strict-Transport-Security", "max-age=soon"), want: "hsts-invalid"},
		{name: "hsts short", mutate: set("Strict-Transport-Security", "max-age=86400; includeSubDomains"), want: "hsts-short-max-age"},
		{name: "hsts quoted", mutate: set("Strict-Transport-Security", `max-age="31536000"; includeSubDomains`), want: ""},
		{name: "hsts no subdomains", mutate: set("Strict-Transport-Security", "max-age=31536000"), want: "hsts-no-include-subdomains"},
		{name: "hsts preload too short", mutate: set("Strict-Transport-Security", "max-age=20000000; includeSubDomains; preload"), want: "hsts-preload-invalid"},
		{name: "hsts preload without subdomains", mutate: set("Strict-Transport-Security", "max-age=31536000; preload"), want: "hsts-no-include-subdomains,hsts-preload-invalid"},
		{name: "hsts ignored over http", mutate: del("Strict-Transport-Security"), plain: true, want: "plain-http"},

		{name: "csp missing", mutate: del("Content-Security-Policy"), want: "csp-missing,framing-missing"},
		{name: "csp report only", mutate: func(h http.Header) {
			h.Set("Content-Security-Policy-Report-Only", h.Get("Content-Security-Policy"))
			h.Del("Content-Security-Policy")
		}, want: "csp-report-only,framing-missing"},
		{name: "csp no script restriction", mutate: set("Content-Security-Policy", "img-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"), want: "csp-no-script-restriction"},
		{name: "csp unsafe inline", mutate: set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"), want: "csp-unsafe-inline"},
		{name: "csp unsafe inline with nonce", mutate: set("Content-Security-Policy", "script-src 'nonce-r4nd0m' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"), want: ""},
		{name: "csp unsafe eval", mutate: set("Content-Security-Policy", "script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"), want: "csp-unsafe-eval"},
		{name: "csp wildcard", mutate: set("Content-Security-Policy", "script-src 'self' https:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"), want: "csp-wildcard-source"},
		{name: "csp star", mutate: set("Content-Security-Policy", "default-src *; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"), want: "csp-wildcard-source"},
		{name: "csp strict-dynamic ignores hosts", mutate: set("Content-Security-Policy", "script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"), want: ""},
		{name: "csp subdomain wildcard ok", mutate: set("Content-Security-Policy", "script-src https://*.example.com; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"), want: ""},
		{name: "csp object-src", mutate: set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'"), want: "csp-object-src"},
		{name: "csp base-uri", mutate: set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"), want: "csp-base-uri"},
		{name: "csp second policy closes gap", mutate: func(h http.Header) {
			h.Set("Content-Security-Policy", "default-src * 'unsafe-inline'; frame-ancestors 'none'")
			h.Add("Content-Security-Policy", "script-src 'self'; object-src 'none'; base-uri 'none'")
		}, want: ""},
		{name: "csp case insensitive", mutate: set("Content-Security-Policy", "DEFAULT-SRC 'SELF' 'UNSAFE-EVAL'; OBJECT-SRC 'NONE'; BASE-URI 'NONE'; FRAME-ANCESTORS 'NONE'"), want: "csp-unsafe-eval"},

		{name: "xcto missing", mutate: del("X-Content-Type-Options"), want: "xcto-missing"},
		{name: "xcto wrong", mutate: set("X-Content-Type-Options", "sniff"), want: "xcto-missing"},

		{name: "framing missing", mutate: set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'"), want: "framing-missing"},
		{name: "xfo deny ok", mutate: func(h http.Header) {
			h.Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'")
			h.Set("X-Frame-Options", "deny")
		}, want: ""},
		{name: "xfo allow-from", mutate: func(h http.Header) {
			h.Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'")
			h.Set("X-Frame-Options", "ALLOW-FROM https://example.com")
		}, want: "xfo-allow-from"},
		{name: "xfo invalid", mutate: func(h http.Header) {
			h.Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'")
			h.Set("X-Frame-Options", "yes please")
		}, want: "xfo-invalid"},
		{name: "frame-ancestors wins over bad xfo", mutate: set("X-Frame-Options", "nonsense"), want: ""},

		{name: "referrer missing", mutate: del("Referrer-Policy"), want: "referrer-policy-missing"},
		{name: "referrer unsafe", mutate: set("Referrer-Policy", "unsafe-url"), want: "referrer-policy-unsafe"},
		{name: "referrer downgrade", mutate: set("Referrer-Policy", "no-referrer-when-downgrade"), want: "referrer-policy-unsafe"},
		{name: "referrer last valid wins", mutate: set("Referrer-Policy", "unsafe-url, strict-origin, made-up"), want: ""},
		{name: "referrer invalid", mutate: set("Referrer-Policy", "sometimes"), want: "referrer-policy-invalid"},

		{name: "permissions missing", mutate: del("Permissions-Policy"), want: "permissions-policy-missing"},
		{name: "feature policy", mutate: set("Feature-Policy", "camera 'none'"), want: "feature-policy-deprecated"},

		{name: "coop missing", mutate: del("Cross-Origin-Opener-Policy"), want: "coop-missing"},
		{name: "coop invalid", mutate: set("Cross-Origin-Opener-Policy", "same-site"), want: "coop-invalid"},
		{name: "coop with report-to", mutate: set("Cross-Origin-Opener-Policy", `same-origin; report-to="coop"`), want: ""},
		{name: "coep invalid", mutate: set("Cross-Origin-Embedder-Policy", "require-everything"), want: "coep-invalid"},
		{name: "corp invalid", mutate: set("Cross-Origin-Resource-Policy", "nobody"), want: "corp-invalid"},

		{name: "xxss enabled", mutate: set("X-XSS-Protection", "1; mode=block"), want: "xxss-enabled"},
		{name: "xxss disabled ok", mutate: set("X-XSS-Protection", "0"), want: ""},

		{name: "server version", mutate: set("Server", "nginx/1.25.3"), want: "server-version"},
		{name: "server without version", mutate: set("Server", "nginx"), want: ""},
		{name: "powered by", mutate: set("X-Powered-By", "PHP/8.3.1"), want: "powered-by"},
		{name: "aspnet version", mutate: set("X-AspNet-Version", "4.0.30319"), want: "powered-by"},

		{name: "cookie no flags", mutate: set("Set-Cookie", "sid=1"), want: "cookie-no-httponly,cookie-no-samesite,cookie-no-secure"},
		{name: "cookie samesite none insecure", mutate: set("Set-Cookie", "sid=1; HttpOnly; SameSite=None"), want: "cookie-no-secure,cookie-samesite-none-insecure"},
		{name: "cookie host prefix with domain", mutate: set("Set-Cookie", "__Host-sid=1; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=example.com"), want: "cookie-prefix-invalid"},
		{name: "cookie secure prefix", mutate: set("Set-Cookie", "__Secure-id=1; HttpOnly; SameSite=Strict"), want: "cookie-no-secure,cookie-prefix-invalid"},

		{name: "cors wildcard", mutate: set("Access-Control-Allow-Origin", "*"), want: ""},
		{name: "cors wildcard credentials", mutate: func(h http.Header) {
			h.Set("Access-Control-Allow-Origin", "*")
			h.Set("Access-Control-Allow-Credentials", "true")
		}, want: "cors-wildcard-credentials"},
		{name: "cors null", mutate: set("Access-Control-Allow-Origin", "null"), want: "cors-null-origin"},
		{name: "cors reflected", mutate: set("Access-Control-Allow-Origin", "https://probe.example"), probe: "https://probe.example", want: "cors-reflected-origin"},
		{name: "cors reflected credentials", mutate: func(h http.Header) {
			h.Set("Access-Control-Allow-Origin", "https://probe.example")
			h.Set("Access-Control-Allow-Credentials", "true")
		}, probe: "https://probe.example", want: "cors-reflected-credentials"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := Input{Header: good(), HTTPS: !tt.plain, HTTPRedirect: tt.redirect, ProbeOrigin: tt.probe}
			if tt.mutate != nil {
				tt.mutate(in.Header)
			}
			fs, _, _ := Analyze(in)
			got := strings.Join(rulesOf(fs), ",")
			if got != tt.want {
				t.Errorf("rules = %q, want %q", got, tt.want)
			}
		})
	}
}

func del(name string) func(http.Header) {
	return func(h http.Header) { h.Del(name) }
}

func set(name, value string) func(http.Header) {
	return func(h http.Header) { h.Set(name, value) }
}

func TestScoring(t *testing.T) {
	h := good()
	h.Del("Set-Cookie")
	for i := 0; i < 10; i++ {
		h.Add("Set-Cookie", "c"+string(rune('a'+i))+"=1")
	}
	fs, score, grade := Analyze(Input{Header: h, HTTPS: true})
	if len(fs) != 30 {
		t.Fatalf("want 30 cookie findings, got %d", len(fs))
	}
	if score != 100-CookiePenaltyCap || grade != "B" {
		t.Errorf("score=%d grade=%s, cookie penalties must be capped at %d", score, grade, CookiePenaltyCap)
	}

	h = http.Header{}
	h.Set("X-XSS-Protection", "1")
	h.Set("Server", "Apache/2.4.1")
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Credentials", "true")
	if _, score, grade := Analyze(Input{Header: h, HTTPS: false, HTTPRedirect: RedirectMissing}); score != 0 || grade != "F" {
		t.Errorf("score must floor at 0, got %d %s", score, grade)
	}
}

func TestGrades(t *testing.T) {
	tests := []struct {
		score int
		grade string
	}{{100, "A"}, {90, "A"}, {89, "B"}, {80, "B"}, {79, "C"}, {70, "C"}, {69, "D"}, {60, "D"}, {59, "F"}, {0, "F"}}
	for _, tt := range tests {
		if got := Grade(tt.score); got != tt.grade {
			t.Errorf("Grade(%d) = %s, want %s", tt.score, got, tt.grade)
		}
	}
	if GradeRank("a") != 0 || GradeRank("F") != 4 || GradeRank("E") != -1 {
		t.Error("GradeRank")
	}
}

func TestRuleRegistry(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Rules() {
		if seen[r.ID] {
			t.Errorf("duplicate rule %s", r.ID)
		}
		seen[r.ID] = true
		if r.Title == "" || r.Help == "" {
			t.Errorf("rule %s lacks title or help", r.ID)
		}
		if (r.Severity == Info) != (r.Penalty == 0) {
			t.Errorf("rule %s: info rules must have penalty 0 and others > 0", r.ID)
		}
		if _, ok := LookupRule(r.ID); !ok {
			t.Errorf("LookupRule(%s) failed", r.ID)
		}
	}
}

func TestValueTruncated(t *testing.T) {
	h := good()
	h.Set("X-Powered-By", strings.Repeat("x", 500))
	fs, _, _ := Analyze(Input{Header: h, HTTPS: true})
	if len(fs) != 1 || len(fs[0].Value) != maxValueLen+3 {
		t.Fatalf("value not truncated: %+v", fs)
	}
}
