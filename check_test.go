package secheaders

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func secureHandler(w http.ResponseWriter, r *http.Request) {
	for k, v := range good() {
		w.Header()[k] = v
	}
	if o := r.Header.Get("Origin"); o != "" && r.URL.Path == "/reflect" {
		w.Header().Set("Access-Control-Allow-Origin", o)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
	_, _ = w.Write([]byte("ok"))
}

func newTLSChecker(srv *httptest.Server) *Checker {
	c := NewChecker(false)
	c.Client = srv.Client()
	c.CheckHTTPRedirect = false
	return c
}

func TestCheckTLSServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(secureHandler))
	defer srv.Close()

	res, err := newTLSChecker(srv).Check(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatal(err)
	}
	if res.Grade != "A" || res.Score != 100 || res.StatusCode != 200 || len(res.Findings) != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestCheckReflectedOrigin(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(secureHandler))
	defer srv.Close()

	res, err := newTLSChecker(srv).Check(context.Background(), srv.URL+"/reflect")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rulesOf(res.Findings), ","); got != "cors-reflected-credentials" {
		t.Fatalf("rules = %s", got)
	}
	c := newTLSChecker(srv)
	c.ProbeOrigin = ""
	res, err = c.Check(context.Background(), srv.URL+"/reflect")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("probe disabled but findings: %v", rulesOf(res.Findings))
	}
}

func TestCheckRedirects(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/middle", http.StatusMovedPermanently)
		case "/middle":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/ftp":
			w.Header().Set("Location", "ftp://example.com/")
			w.WriteHeader(http.StatusFound)
		default:
			secureHandler(w, r)
		}
	}))
	defer srv.Close()

	c := newTLSChecker(srv)
	res, err := c.Check(context.Background(), srv.URL+"/start")
	if err != nil {
		t.Fatal(err)
	}
	if res.FinalURL != srv.URL+"/final" || len(res.Redirects) != 2 || res.Grade != "A" {
		t.Fatalf("result = %+v", res)
	}

	c.FollowRedirects = false
	res, err = c.Check(context.Background(), srv.URL+"/start")
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusMovedPermanently || res.FinalURL != srv.URL+"/start" {
		t.Fatalf("no-follow result = %+v", res)
	}

	c.FollowRedirects = true
	c.MaxRedirects = 3
	if _, err := c.Check(context.Background(), srv.URL+"/loop"); err == nil || !strings.Contains(err.Error(), "more than 3 redirects") {
		t.Fatalf("loop err = %v", err)
	}
	if _, err := c.Check(context.Background(), srv.URL+"/ftp"); err == nil || !strings.Contains(err.Error(), "unsupported scheme") {
		t.Fatalf("ftp err = %v", err)
	}
}

func TestCheckPlainHTTPTarget(t *testing.T) {
	// A plain HTTP server that redirects everything to an HTTPS server.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(secureHandler))
	defer tlsSrv.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, tlsSrv.URL+r.URL.Path, http.StatusMovedPermanently)
	}))
	defer plain.Close()

	c := NewChecker(false)
	c.Client = tlsSrv.Client()
	res, err := c.Check(context.Background(), plain.URL+"/x")
	if err != nil {
		t.Fatal(err)
	}
	if res.HTTPRedirect != "ok" || res.Grade != "A" || !strings.HasPrefix(res.FinalURL, "https://") {
		t.Fatalf("result = %+v", res)
	}

	// Without following, the plain HTTP response itself is graded.
	c.FollowRedirects = false
	res, err = c.Check(context.Background(), plain.URL+"/x")
	if err != nil {
		t.Fatal(err)
	}
	if res.HTTPRedirect != "" || !strings.Contains(strings.Join(rulesOf(res.Findings), ","), "plain-http") {
		t.Fatalf("no-follow result = %+v", res)
	}

	// An HTTP site that serves content instead of redirecting.
	insecure := httptest.NewServer(http.HandlerFunc(secureHandler))
	defer insecure.Close()
	c.FollowRedirects = true
	res, err = c.Check(context.Background(), insecure.URL+"/")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rulesOf(res.Findings), ",")
	if res.HTTPRedirect != "missing" || got != "http-not-redirected,plain-http" {
		t.Fatalf("http_redirect=%q rules=%s", res.HTTPRedirect, got)
	}
}

func TestCheckErrors(t *testing.T) {
	c := NewChecker(false)
	for _, u := range []string{"", "example.com", "ftp://example.com/", "https://"} {
		if _, err := c.Check(context.Background(), u); err == nil || !strings.Contains(err.Error(), "invalid URL") {
			t.Errorf("Check(%q) err = %v", u, err)
		}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(secureHandler))
	srv.Close()
	if _, err := c.Check(context.Background(), srv.URL); err == nil {
		t.Error("expected connection error")
	}
}

func TestParseHeaders(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		status  int
		header  string
		value   string
		count   int
		errText string
	}{
		{name: "curl -I", input: "HTTP/2 200 \r\ncontent-type: text/html\r\nstrict-transport-security: max-age=1\r\n\r\n",
			status: 200, header: "Strict-Transport-Security", value: "max-age=1", count: 1},
		{name: "no status line", input: "X-Frame-Options: DENY\n", header: "X-Frame-Options", value: "DENY", count: 1},
		{name: "redirect chain keeps last", input: "HTTP/1.1 301 Moved\nLocation: https://example.com/\nServer: a\n\nHTTP/1.1 200 OK\nServer: b\n",
			status: 200, header: "Server", value: "b", count: 1},
		{name: "repeated cookies", input: "HTTP/1.1 200 OK\nSet-Cookie: a=1\nSet-Cookie: b=2\n", status: 200, header: "Set-Cookie", value: "a=1", count: 2},
		{name: "colon in value", input: "Location: https://example.com:8443/x\n", header: "Location", value: "https://example.com:8443/x", count: 1},
		{name: "empty", input: "\n\n", errText: "no headers found"},
		{name: "garbage", input: "HTTP/1.1 200 OK\nthis is not a header\n", errText: "not a header field"},
		{name: "folding", input: "X-A: 1\n  continued\n", errText: "folding"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, h, err := ParseHeaders(strings.NewReader(tt.input))
			if tt.errText != "" {
				if err == nil || !strings.Contains(err.Error(), tt.errText) {
					t.Fatalf("err = %v, want %q", err, tt.errText)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if status != tt.status || h.Get(tt.header) != tt.value || len(h.Values(tt.header)) != tt.count {
				t.Fatalf("status=%d header=%v", status, h)
			}
		})
	}
}

func TestAnalyzeHeaders(t *testing.T) {
	res := AnalyzeHeaders("saved.txt", 200, good(), true)
	if res.Target != "saved.txt" || res.Grade != "A" {
		t.Fatalf("res = %+v", res)
	}
	res = AnalyzeHeaders("saved.txt", 200, good(), false)
	if res.Grade != "C" || res.Score != 70 {
		t.Fatalf("plain HTTP res = %+v", res)
	}
}
