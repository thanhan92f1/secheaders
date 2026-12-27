package secheaders

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Finding is one problem (or informational note) about a response.
type Finding struct {
	Rule     string   `json:"rule"`
	Header   string   `json:"header,omitempty"`
	Severity Severity `json:"severity"`
	Penalty  int      `json:"penalty"`
	Message  string   `json:"message"`
	Value    string   `json:"value,omitempty"`
}

// Input is what Analyze looks at: the response headers plus facts about how
// the response was obtained.
type Input struct {
	// Header holds the response headers. Multiple Set-Cookie headers must be
	// kept as separate values, as net/http does.
	Header http.Header

	// HTTPS reports whether the response was received over TLS. HSTS and
	// cookie Secure checks only apply to HTTPS responses.
	HTTPS bool

	// ProbeOrigin is the Origin request header that was sent, if any. It
	// lets Analyze detect servers that reflect arbitrary origins in
	// Access-Control-Allow-Origin.
	ProbeOrigin string

	// HTTPRedirect is the result of requesting the http:// variant of the
	// URL: RedirectUnknown if it was not checked or could not be reached.
	HTTPRedirect RedirectResult
}

// RedirectResult is the outcome of the HTTP to HTTPS redirect check.
type RedirectResult int

// Possible outcomes of the redirect check.
const (
	RedirectUnknown RedirectResult = iota
	RedirectToHTTPS
	RedirectMissing
)

// maxValueLen bounds how much of a header value is copied into a finding.
const maxValueLen = 200

// Analyze evaluates the headers and returns the findings, the score (100
// minus penalties, floored at 0) and the letter grade. Findings are ordered
// by severity, then rule ID.
func Analyze(in Input) (findings []Finding, score int, grade string) {
	a := &analyzer{in: in, h: in.Header}
	if a.h == nil {
		a.h = http.Header{}
	}
	if !in.HTTPS {
		a.add("plain-http", "", "")
	}
	if in.HTTPRedirect == RedirectMissing {
		a.add("http-not-redirected", "", "")
	}
	a.hsts()
	policies := a.csp()
	a.framing(policies)
	a.contentTypeOptions()
	a.referrerPolicy()
	a.permissionsPolicy()
	a.crossOrigin()
	a.xssProtection()
	a.disclosure()
	a.cookies()
	a.cors()

	sortFindings(a.out)
	score = 100
	cookiePenalty := 0
	for _, f := range a.out {
		if strings.HasPrefix(f.Rule, "cookie-") {
			p := min(f.Penalty, CookiePenaltyCap-cookiePenalty)
			cookiePenalty += p
			score -= p
			continue
		}
		score -= f.Penalty
	}
	score = max(score, 0)
	return a.out, score, Grade(score)
}

type analyzer struct {
	in  Input
	h   http.Header
	out []Finding
}

func (a *analyzer) add(rule, message, value string) {
	r, ok := ruleIndex[rule]
	if !ok {
		panic("secheaders: unknown rule " + rule)
	}
	if message == "" {
		message = r.Title
	}
	if len(value) > maxValueLen {
		value = value[:maxValueLen] + "..."
	}
	a.out = append(a.out, Finding{
		Rule:     r.ID,
		Header:   r.Header,
		Severity: r.Severity,
		Penalty:  r.Penalty,
		Message:  message,
		Value:    value,
	})
}

// get returns all values of a header joined with ", " (RFC 9110 field
// combination) and whether the header was present at all.
func (a *analyzer) get(name string) (string, bool) {
	vals := a.h.Values(name)
	if len(vals) == 0 {
		return "", false
	}
	return strings.TrimSpace(strings.Join(vals, ", ")), true
}

func (a *analyzer) hsts() {
	if !a.in.HTTPS {
		return // browsers ignore HSTS received over plain HTTP
	}
	// Only the first header is honoured by browsers (RFC 6797 section 8.1).
	vals := a.h.Values("Strict-Transport-Security")
	if len(vals) == 0 {
		a.add("hsts-missing", "", "")
		return
	}
	v := vals[0]
	maxAge := int64(-1)
	var includeSub, preload bool
	for _, d := range strings.Split(v, ";") {
		name, val, _ := strings.Cut(strings.TrimSpace(d), "=")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "max-age":
			n, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(val), `"`), 10, 64)
			if err == nil && n >= 0 {
				maxAge = n
			}
		case "includesubdomains":
			includeSub = true
		case "preload":
			preload = true
		}
	}
	switch {
	case maxAge < 0:
		a.add("hsts-invalid", "Strict-Transport-Security has no valid max-age", v)
		return
	case maxAge == 0:
		a.add("hsts-invalid", "Strict-Transport-Security max-age=0 disables HSTS", v)
		return
	case maxAge < 15552000:
		a.add("hsts-short-max-age", "HSTS max-age is "+strconv.FormatInt(maxAge, 10)+" seconds (less than 180 days)", v)
	}
	if preload && (maxAge < 31536000 || !includeSub) {
		a.add("hsts-preload-invalid", "", v)
	}
	if !includeSub {
		a.add("hsts-no-include-subdomains", "", v)
	}
}

// policy is one parsed CSP: directive name -> source list (lower-cased).
type policy map[string][]string

func parseCSP(header string) []policy {
	var out []policy
	for _, raw := range strings.Split(header, ",") {
		p := policy{}
		for _, d := range strings.Split(raw, ";") {
			fields := strings.Fields(strings.ToLower(d))
			if len(fields) == 0 {
				continue
			}
			if _, dup := p[fields[0]]; dup {
				continue // the first occurrence wins
			}
			p[fields[0]] = fields[1:]
		}
		if len(p) > 0 {
			out = append(out, p)
		}
	}
	return out
}

// sources returns the effective source list for a fetch directive, falling
// back to default-src, and whether any applies.
func (p policy) sources(directive string) ([]string, bool) {
	if s, ok := p[directive]; ok {
		return s, true
	}
	s, ok := p["default-src"]
	return s, ok
}

func has(list []string, items ...string) bool {
	for _, s := range list {
		for _, it := range items {
			if s == it {
				return true
			}
		}
	}
	return false
}

func hasPrefix(list []string, prefixes ...string) bool {
	for _, s := range list {
		for _, p := range prefixes {
			if strings.HasPrefix(s, p) {
				return true
			}
		}
	}
	return false
}

// all reports whether cond holds for every policy. Multiple enforced
// policies are intersected by browsers, so a weakness only matters if no
// policy closes it.
func all(ps []policy, cond func(policy) bool) bool {
	for _, p := range ps {
		if !cond(p) {
			return false
		}
	}
	return len(ps) > 0
}

func (a *analyzer) csp() []policy {
	v, ok := a.get("Content-Security-Policy")
	policies := parseCSP(v)
	if !ok || len(policies) == 0 {
		if ro, ok := a.get("Content-Security-Policy-Report-Only"); ok && ro != "" {
			a.add("csp-report-only", "", ro)
		} else {
			a.add("csp-missing", "", "")
		}
		return nil
	}
	scriptSrc := func(p policy) ([]string, bool) {
		if s, ok := p["script-src-elem"]; ok && p["script-src"] == nil {
			return s, true
		}
		return p.sources("script-src")
	}
	if all(policies, func(p policy) bool { _, ok := scriptSrc(p); return !ok }) {
		a.add("csp-no-script-restriction", "", v)
	} else {
		if all(policies, func(p policy) bool {
			s, ok := scriptSrc(p)
			// Nonces, hashes and 'strict-dynamic' make browsers ignore
			// 'unsafe-inline' (CSP Level 2 and later).
			return !ok || (has(s, "'unsafe-inline'") && !hasPrefix(s, "'nonce-", "'sha256-", "'sha384-", "'sha512-") && !has(s, "'strict-dynamic'"))
		}) {
			a.add("csp-unsafe-inline", "", v)
		}
		if all(policies, func(p policy) bool { s, ok := scriptSrc(p); return !ok || has(s, "'unsafe-eval'") }) {
			a.add("csp-unsafe-eval", "", v)
		}
		if all(policies, func(p policy) bool {
			s, ok := scriptSrc(p)
			return !ok || (!has(s, "'strict-dynamic'") && (has(s, "*", "http:", "https:", "data:", "blob:") || has(s, "http://*", "https://*")))
		}) {
			a.add("csp-wildcard-source", "", v)
		}
	}
	if all(policies, func(p policy) bool {
		s, ok := p.sources("object-src")
		return !ok || len(s) != 1 || s[0] != "'none'"
	}) {
		a.add("csp-object-src", "", v)
	}
	if all(policies, func(p policy) bool { _, ok := p["base-uri"]; return !ok }) {
		a.add("csp-base-uri", "", v)
	}
	return policies
}

func (a *analyzer) framing(policies []policy) {
	for _, p := range policies {
		if _, ok := p["frame-ancestors"]; ok {
			return // frame-ancestors supersedes X-Frame-Options
		}
	}
	v, ok := a.get("X-Frame-Options")
	if !ok {
		a.add("framing-missing", "", "")
		return
	}
	switch u := strings.ToUpper(strings.TrimSpace(v)); {
	case u == "DENY" || u == "SAMEORIGIN":
	case strings.HasPrefix(u, "ALLOW-FROM"):
		a.add("xfo-allow-from", "", v)
	default:
		a.add("xfo-invalid", "", v)
	}
}

func (a *analyzer) contentTypeOptions() {
	v, ok := a.get("X-Content-Type-Options")
	if !ok {
		a.add("xcto-missing", "", "")
		return
	}
	if !strings.EqualFold(strings.TrimSpace(strings.Split(v, ",")[0]), "nosniff") {
		a.add("xcto-missing", "X-Content-Type-Options is present but not nosniff", v)
	}
}

var referrerPolicies = map[string]bool{
	"no-referrer": true, "no-referrer-when-downgrade": true, "origin": true,
	"origin-when-cross-origin": true, "same-origin": true, "strict-origin": true,
	"strict-origin-when-cross-origin": true, "unsafe-url": true,
}

func (a *analyzer) referrerPolicy() {
	v, ok := a.get("Referrer-Policy")
	if !ok {
		a.add("referrer-policy-missing", "", "")
		return
	}
	// Browsers use the last value they understand.
	effective := ""
	for _, tok := range strings.Split(v, ",") {
		if t := strings.ToLower(strings.TrimSpace(tok)); referrerPolicies[t] {
			effective = t
		}
	}
	switch effective {
	case "":
		a.add("referrer-policy-invalid", "", v)
	case "unsafe-url", "no-referrer-when-downgrade":
		a.add("referrer-policy-unsafe", "Referrer-Policy "+effective+" leaks full URLs to other origins", v)
	}
}

func (a *analyzer) permissionsPolicy() {
	_, hasPP := a.get("Permissions-Policy")
	if fp, ok := a.get("Feature-Policy"); ok {
		a.add("feature-policy-deprecated", "", fp)
	}
	if !hasPP {
		a.add("permissions-policy-missing", "", "")
	}
}

func (a *analyzer) crossOrigin() {
	check := func(header, missing, invalid string, allowed ...string) {
		v, ok := a.get(header)
		if !ok {
			a.add(missing, "", "")
			return
		}
		// Ignore parameters such as report-to="endpoint".
		token, _, _ := strings.Cut(strings.ToLower(v), ";")
		if !has([]string{strings.TrimSpace(token)}, allowed...) {
			a.add(invalid, "", v)
		}
	}
	check("Cross-Origin-Opener-Policy", "coop-missing", "coop-invalid",
		"same-origin", "same-origin-allow-popups", "unsafe-none", "noopener-allow-popups")
	check("Cross-Origin-Embedder-Policy", "coep-missing", "coep-invalid",
		"require-corp", "credentialless", "unsafe-none")
	check("Cross-Origin-Resource-Policy", "corp-missing", "corp-invalid",
		"same-origin", "same-site", "cross-origin")
}

func (a *analyzer) xssProtection() {
	v, ok := a.get("X-XSS-Protection")
	if ok && strings.TrimSpace(strings.Split(v, ";")[0]) != "0" {
		a.add("xxss-enabled", "", v)
	}
}

var versionRe = regexp.MustCompile(`\d+\.\d+`)

func (a *analyzer) disclosure() {
	if v, ok := a.get("Server"); ok && versionRe.MatchString(v) {
		a.add("server-version", "", v)
	}
	for _, h := range []string{"X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Runtime-Version"} {
		if v, ok := a.get(h); ok && v != "" {
			a.add("powered-by", h+" discloses the technology stack", v)
		}
	}
}

func (a *analyzer) cookies() {
	resp := http.Response{Header: a.h}
	for _, c := range resp.Cookies() {
		name := c.Name
		if a.in.HTTPS && !c.Secure {
			a.add("cookie-no-secure", "Cookie "+name+" is not marked Secure", "")
		}
		if !c.HttpOnly {
			a.add("cookie-no-httponly", "Cookie "+name+" is not marked HttpOnly", "")
		}
		switch c.SameSite {
		case 0:
			a.add("cookie-no-samesite", "Cookie "+name+" has no SameSite attribute", "")
		case http.SameSiteNoneMode:
			if !c.Secure {
				a.add("cookie-samesite-none-insecure", "Cookie "+name+" has SameSite=None but is not Secure", "")
			}
		}
		switch {
		case strings.HasPrefix(name, "__Host-") && (!c.Secure || c.Path != "/" || c.Domain != ""):
			a.add("cookie-prefix-invalid", "Cookie "+name+" needs Secure, Path=/ and no Domain", "")
		case strings.HasPrefix(name, "__Secure-") && !c.Secure:
			a.add("cookie-prefix-invalid", "Cookie "+name+" needs Secure", "")
		}
	}
}

func (a *analyzer) cors() {
	acao, ok := a.get("Access-Control-Allow-Origin")
	if !ok {
		return
	}
	acac, _ := a.get("Access-Control-Allow-Credentials")
	creds := strings.EqualFold(acac, "true")
	switch {
	case acao == "*" && creds:
		a.add("cors-wildcard-credentials", "", acao)
	case strings.EqualFold(acao, "null"):
		a.add("cors-null-origin", "", acao)
	case a.in.ProbeOrigin != "" && strings.EqualFold(acao, a.in.ProbeOrigin):
		if creds {
			a.add("cors-reflected-credentials", "", acao)
		} else {
			a.add("cors-reflected-origin", "", acao)
		}
	}
}

var severityOrder = map[Severity]int{High: 0, Medium: 1, Low: 2, Info: 3}

func sortFindings(fs []Finding) {
	// Insertion sort keeps equal elements in discovery order and the
	// slices are tiny.
	less := func(x, y Finding) bool {
		if severityOrder[x.Severity] != severityOrder[y.Severity] {
			return severityOrder[x.Severity] < severityOrder[y.Severity]
		}
		return x.Rule < y.Rule
	}
	for i := 1; i < len(fs); i++ {
		for j := i; j > 0 && less(fs[j], fs[j-1]); j-- {
			fs[j], fs[j-1] = fs[j-1], fs[j]
		}
	}
}
