package secheaders

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Result is the outcome of checking one URL or one saved response.
type Result struct {
	// Target is the URL or file name that was checked.
	Target string `json:"target"`

	// FinalURL is the URL whose response was analysed, after redirects.
	FinalURL string `json:"final_url,omitempty"`

	// StatusCode is the HTTP status of the analysed response (0 if unknown).
	StatusCode int `json:"status_code,omitempty"`

	// Redirects lists the URLs that answered with a redirect, in order.
	Redirects []string `json:"redirects,omitempty"`

	// HTTPRedirect describes the http:// to https:// check: "ok",
	// "missing" or "" when not checked.
	HTTPRedirect string `json:"http_redirect,omitempty"`

	Score    int       `json:"score"`
	Grade    string    `json:"grade"`
	Findings []Finding `json:"findings"`
}

// Checker fetches URLs and analyses their headers. The zero value is not
// usable; create one with NewChecker.
type Checker struct {
	// Client performs the requests. Its CheckRedirect is overridden.
	Client *http.Client

	// FollowRedirects makes the checker follow up to MaxRedirects
	// redirects and analyse the final response.
	FollowRedirects bool

	// MaxRedirects bounds redirect chains when FollowRedirects is set.
	MaxRedirects int

	// CheckHTTPRedirect additionally requests the http:// variant of
	// https:// URLs and reports when it does not redirect to HTTPS.
	CheckHTTPRedirect bool

	// ProbeOrigin, if set, is sent as the Origin request header to detect
	// CORS configurations that reflect arbitrary origins.
	ProbeOrigin string

	// UserAgent is sent with every request.
	UserAgent string
}

// DefaultProbeOrigin is an origin that no real site allow-lists.
const DefaultProbeOrigin = "https://secheaders-probe.invalid"

// NewChecker returns a Checker with a 15 second timeout, redirect following
// enabled (10 hops), the HTTP to HTTPS check enabled and the CORS probe on.
// If insecure is true, TLS certificates are not verified.
func NewChecker(insecure bool) *Checker {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // explicit user opt-in
	}
	return &Checker{
		Client:            &http.Client{Transport: tr, Timeout: 15 * time.Second},
		FollowRedirects:   true,
		MaxRedirects:      10,
		CheckHTTPRedirect: true,
		ProbeOrigin:       DefaultProbeOrigin,
		UserAgent:         "secheaders (+https://github.com/thanhan92f1/secheaders)",
	}
}

// Check fetches rawURL (http or https) with GET and analyses the response.
func (c *Checker) Check(ctx context.Context, rawURL string) (*Result, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid URL %q: want http:// or https:// with a host", rawURL)
	}
	res := &Result{Target: rawURL}
	current := u
	var resp *head
	for hops := 0; ; hops++ {
		resp, err = c.fetch(ctx, current, c.ProbeOrigin)
		if err != nil {
			return nil, err
		}
		loc := resp.Header.Get("Location")
		if !c.FollowRedirects || !isRedirect(resp.StatusCode) || loc == "" {
			break
		}
		if hops >= c.MaxRedirects {
			return nil, fmt.Errorf("%s: more than %d redirects", rawURL, c.MaxRedirects)
		}
		next, err := current.Parse(loc)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid redirect location %q", current, loc)
		}
		if next.Scheme != "http" && next.Scheme != "https" {
			return nil, fmt.Errorf("%s: redirect to unsupported scheme %q", current, next.Scheme)
		}
		res.Redirects = append(res.Redirects, current.String())
		current = next
	}
	res.FinalURL = current.String()
	res.StatusCode = resp.StatusCode

	in := Input{Header: resp.Header, HTTPS: current.Scheme == "https", ProbeOrigin: c.ProbeOrigin}
	if c.CheckHTTPRedirect {
		in.HTTPRedirect = c.httpRedirect(ctx, u, res)
	}
	res.Findings, res.Score, res.Grade = Analyze(in)
	return res, nil
}

// httpRedirect requests the http:// variant of the original URL. For an
// http:// target whose redirects were followed, the chain itself answers
// the question.
func (c *Checker) httpRedirect(ctx context.Context, orig *url.URL, res *Result) RedirectResult {
	if orig.Scheme == "http" {
		if !c.FollowRedirects {
			return RedirectUnknown
		}
		return redirectVerdict(strings.HasPrefix(res.FinalURL, "https://"), res)
	}
	plain := *orig
	plain.Scheme = "http"
	if p := plain.Port(); p == "443" {
		plain.Host = plain.Hostname()
	} else if p != "" {
		return RedirectUnknown // non-default HTTPS port: no obvious HTTP twin
	}
	resp, err := c.fetch(ctx, &plain, "")
	if err != nil {
		return RedirectUnknown // port 80 closed or filtered is acceptable
	}
	loc, _ := plain.Parse(resp.Header.Get("Location"))
	ok := isRedirect(resp.StatusCode) && loc != nil && loc.Scheme == "https"
	return redirectVerdict(ok, res)
}

func redirectVerdict(ok bool, res *Result) RedirectResult {
	if ok {
		res.HTTPRedirect = "ok"
		return RedirectToHTTPS
	}
	res.HTTPRedirect = "missing"
	return RedirectMissing
}

// head is the part of a response the checker keeps; the body is discarded.
type head struct {
	StatusCode int
	Header     http.Header
}

func (c *Checker) fetch(ctx context.Context, u *url.URL, origin string) (*head, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	client := *c.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	// Only headers are needed; drain a little so connections can be reused.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	return &head{StatusCode: resp.StatusCode, Header: resp.Header}, nil
}

func isRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// ParseHeaders reads a saved HTTP response head, such as the output of
// "curl -sI URL" or "curl -sD - -o /dev/null URL". An optional status line
// ("HTTP/1.1 200 OK", "HTTP/2 301") may precede the fields. When the input
// contains several responses (a redirect chain), the last one is returned.
// At most 1 MiB is read.
func ParseHeaders(r io.Reader) (status int, header http.Header, err error) {
	br := bufio.NewReader(io.LimitReader(r, 1<<20))
	var blocks [][]string
	var cur []string
	for {
		line, rerr := br.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "HTTP/") && len(cur) > 0 {
			blocks = append(blocks, cur)
			cur = nil
		}
		if line != "" {
			cur = append(cur, line)
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				return 0, nil, rerr
			}
			break
		}
	}
	if len(cur) > 0 {
		blocks = append(blocks, cur)
	}
	if len(blocks) == 0 {
		return 0, nil, errors.New("no headers found")
	}
	lines := blocks[len(blocks)-1]
	if strings.HasPrefix(lines[0], "HTTP/") {
		fields := strings.Fields(lines[0])
		if len(fields) >= 2 {
			status, _ = strconv.Atoi(fields[1])
		}
		lines = lines[1:]
	}
	header = http.Header{}
	for i, l := range lines {
		if l[0] == ' ' || l[0] == '\t' {
			return 0, nil, fmt.Errorf("line %d: obsolete header line folding is not supported", i+1)
		}
		name, value, ok := strings.Cut(l, ":")
		if !ok || strings.TrimSpace(name) == "" || strings.ContainsAny(name, " \t") {
			return 0, nil, fmt.Errorf("line %d: not a header field: %q", i+1, truncate(l, 60))
		}
		header.Add(textproto.CanonicalMIMEHeaderKey(name), strings.TrimSpace(value))
	}
	return status, header, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// AnalyzeHeaders is a convenience wrapper for offline use: it analyses a
// saved response as if it had been received from target (which decides
// whether HTTPS rules apply) and fills a Result.
func AnalyzeHeaders(target string, status int, header http.Header, https bool) *Result {
	res := &Result{Target: target, StatusCode: status}
	res.Findings, res.Score, res.Grade = Analyze(Input{Header: header, HTTPS: https})
	return res
}
