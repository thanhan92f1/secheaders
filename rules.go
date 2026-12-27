package secheaders

import "sort"

// Severity ranks how serious a finding is.
type Severity string

// Severities, from most to least serious. Info findings never cost points.
const (
	High   Severity = "high"
	Medium Severity = "medium"
	Low    Severity = "low"
	Info   Severity = "info"
)

// Rule describes one kind of finding. Penalty is the number of points
// subtracted from the score of 100 each time the rule fires (cookie rules are
// additionally capped, see CookiePenaltyCap).
type Rule struct {
	ID       string   `json:"id"`
	Header   string   `json:"header"`
	Severity Severity `json:"severity"`
	Penalty  int      `json:"penalty"`
	Title    string   `json:"title"`
	Help     string   `json:"help"`
}

// CookiePenaltyCap is the maximum number of points all cookie findings of one
// response can cost together, so that a site setting many cookies is not
// graded F for the cookie flags alone.
const CookiePenaltyCap = 20

const mdn = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/"

var rules = []Rule{
	{"plain-http", "", High, 30, "Response served over plain HTTP",
		"Serve the site over HTTPS only; without TLS no other header can be trusted."},
	{"http-not-redirected", "", Medium, 10, "HTTP is not redirected to HTTPS",
		"Make http:// requests answer with a 301/308 redirect to the https:// URL."},

	{"hsts-missing", "Strict-Transport-Security", High, 20, "Strict-Transport-Security is missing",
		mdn + "Strict-Transport-Security"},
	{"hsts-invalid", "Strict-Transport-Security", High, 20, "Strict-Transport-Security is invalid or disabled",
		"A valid max-age directive greater than zero is required, e.g. max-age=31536000; includeSubDomains."},
	{"hsts-short-max-age", "Strict-Transport-Security", Medium, 10, "HSTS max-age is shorter than 180 days",
		"Use max-age of at least 15552000 (180 days); 31536000 (one year) is the common choice."},
	{"hsts-preload-invalid", "Strict-Transport-Security", Medium, 5, "HSTS preload requested but requirements not met",
		"The preload list requires max-age >= 31536000, includeSubDomains and preload; see https://hstspreload.org/."},
	{"hsts-no-include-subdomains", "Strict-Transport-Security", Info, 0, "HSTS does not cover subdomains",
		"Add includeSubDomains once every subdomain supports HTTPS; it is required for preload eligibility."},

	{"csp-missing", "Content-Security-Policy", High, 20, "Content-Security-Policy is missing",
		mdn + "Content-Security-Policy"},
	{"csp-report-only", "Content-Security-Policy", Medium, 15, "Content-Security-Policy is only report-only",
		"Content-Security-Policy-Report-Only does not block anything; enforce the policy once reports are clean."},
	{"csp-no-script-restriction", "Content-Security-Policy", Medium, 10, "CSP does not restrict scripts",
		"Add script-src or default-src; without them the policy does not mitigate XSS."},
	{"csp-unsafe-inline", "Content-Security-Policy", Medium, 10, "CSP allows inline scripts",
		"Remove 'unsafe-inline' from script-src, or add nonces/hashes (browsers then ignore 'unsafe-inline')."},
	{"csp-unsafe-eval", "Content-Security-Policy", Medium, 5, "CSP allows eval()",
		"Remove 'unsafe-eval' from script-src."},
	{"csp-wildcard-source", "Content-Security-Policy", Medium, 10, "CSP allows scripts from any host",
		"Avoid *, http:, https:, data: and blob: in script-src; list hosts or use nonces with 'strict-dynamic'."},
	{"csp-object-src", "Content-Security-Policy", Low, 5, "CSP does not set object-src 'none'",
		"Add object-src 'none' (directly or via default-src 'none') to block plugin content."},
	{"csp-base-uri", "Content-Security-Policy", Low, 5, "CSP does not restrict base-uri",
		"Add base-uri 'none' or 'self'; base-uri does not fall back to default-src."},

	{"xcto-missing", "X-Content-Type-Options", Medium, 10, "X-Content-Type-Options: nosniff is missing",
		mdn + "X-Content-Type-Options"},

	{"framing-missing", "X-Frame-Options", Medium, 15, "Clickjacking protection is missing",
		"Send Content-Security-Policy: frame-ancestors 'none' (or 'self'), or X-Frame-Options: DENY."},
	{"xfo-allow-from", "X-Frame-Options", Medium, 10, "X-Frame-Options ALLOW-FROM is not supported",
		"Modern browsers ignore ALLOW-FROM; use CSP frame-ancestors instead."},
	{"xfo-invalid", "X-Frame-Options", Medium, 10, "X-Frame-Options value is invalid",
		"Use DENY or SAMEORIGIN, or CSP frame-ancestors."},

	{"referrer-policy-missing", "Referrer-Policy", Low, 5, "Referrer-Policy is missing",
		"Browsers default to strict-origin-when-cross-origin, but setting it explicitly protects older clients."},
	{"referrer-policy-unsafe", "Referrer-Policy", Medium, 10, "Referrer-Policy leaks full URLs",
		"unsafe-url and no-referrer-when-downgrade send full URLs to other origins; use strict-origin-when-cross-origin."},
	{"referrer-policy-invalid", "Referrer-Policy", Low, 5, "Referrer-Policy has no valid value",
		mdn + "Referrer-Policy"},

	{"permissions-policy-missing", "Permissions-Policy", Low, 5, "Permissions-Policy is missing",
		"Disable powerful features you do not use, e.g. Permissions-Policy: camera=(), microphone=(), geolocation=()."},
	{"feature-policy-deprecated", "Feature-Policy", Info, 0, "Feature-Policy is deprecated",
		"Feature-Policy was replaced by Permissions-Policy."},

	{"coop-missing", "Cross-Origin-Opener-Policy", Low, 3, "Cross-Origin-Opener-Policy is missing",
		"Cross-Origin-Opener-Policy: same-origin isolates the browsing context from cross-origin popups."},
	{"coop-invalid", "Cross-Origin-Opener-Policy", Low, 2, "Cross-Origin-Opener-Policy value is invalid",
		mdn + "Cross-Origin-Opener-Policy"},
	{"coep-missing", "Cross-Origin-Embedder-Policy", Info, 0, "Cross-Origin-Embedder-Policy is not set",
		"Only needed for cross-origin isolation (SharedArrayBuffer, precise timers)."},
	{"coep-invalid", "Cross-Origin-Embedder-Policy", Low, 2, "Cross-Origin-Embedder-Policy value is invalid",
		mdn + "Cross-Origin-Embedder-Policy"},
	{"corp-missing", "Cross-Origin-Resource-Policy", Info, 0, "Cross-Origin-Resource-Policy is not set",
		"Set same-origin or same-site on resources that should not be embedded by other sites."},
	{"corp-invalid", "Cross-Origin-Resource-Policy", Low, 2, "Cross-Origin-Resource-Policy value is invalid",
		mdn + "Cross-Origin-Resource-Policy"},

	{"xxss-enabled", "X-XSS-Protection", Low, 5, "X-XSS-Protection enables the legacy XSS auditor",
		"The XSS auditor is removed from modern browsers and could introduce leaks; send 0 or drop the header and use CSP."},

	{"server-version", "Server", Low, 5, "Server header discloses a version",
		"Remove version numbers from the Server header (e.g. nginx server_tokens off, Apache ServerTokens Prod)."},
	{"powered-by", "X-Powered-By", Low, 5, "Header discloses the technology stack",
		"Remove X-Powered-By, X-AspNet-Version and similar headers."},

	{"cookie-no-secure", "Set-Cookie", Medium, 5, "Cookie without Secure",
		"Mark cookies Secure so they are never sent over plain HTTP."},
	{"cookie-no-httponly", "Set-Cookie", Low, 2, "Cookie without HttpOnly",
		"Mark cookies HttpOnly unless JavaScript must read them, especially session cookies."},
	{"cookie-no-samesite", "Set-Cookie", Low, 2, "Cookie without SameSite",
		"Set SameSite=Lax or Strict explicitly to limit cross-site request forgery."},
	{"cookie-samesite-none-insecure", "Set-Cookie", Medium, 5, "SameSite=None cookie without Secure",
		"Browsers reject SameSite=None cookies that are not Secure."},
	{"cookie-prefix-invalid", "Set-Cookie", Medium, 5, "Cookie violates its __Host-/__Secure- prefix rules",
		"__Secure- cookies need Secure; __Host- cookies need Secure, Path=/ and no Domain."},

	{"cors-wildcard-credentials", "Access-Control-Allow-Origin", High, 20, "CORS wildcard combined with credentials",
		"Access-Control-Allow-Origin: * must not be combined with Access-Control-Allow-Credentials: true."},
	{"cors-reflected-credentials", "Access-Control-Allow-Origin", High, 25, "CORS reflects any Origin with credentials",
		"Any website can read authenticated responses; validate Origin against an allow-list."},
	{"cors-reflected-origin", "Access-Control-Allow-Origin", Low, 3, "CORS reflects any Origin",
		"Reflecting arbitrary origins is equivalent to *; make sure the resource is meant to be public."},
	{"cors-null-origin", "Access-Control-Allow-Origin", Medium, 10, "CORS allows the null origin",
		"The null origin can be forged by sandboxed iframes; never allow it."},
}

var ruleIndex = func() map[string]Rule {
	m := make(map[string]Rule, len(rules))
	for _, r := range rules {
		m[r.ID] = r
	}
	return m
}()

// Rules returns every rule, sorted by ID. The slice is a copy.
func Rules() []Rule {
	out := append([]Rule(nil), rules...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// LookupRule returns the rule with the given ID.
func LookupRule(id string) (Rule, bool) {
	r, ok := ruleIndex[id]
	return r, ok
}

// Grade converts a score (0-100) into a letter grade:
// A >= 90, B >= 80, C >= 70, D >= 60, F below 60.
func Grade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	}
	return "F"
}

// GradeRank orders grades: A is 0, F is 4; unknown grades return -1.
func GradeRank(g string) int {
	switch g {
	case "A", "a":
		return 0
	case "B", "b":
		return 1
	case "C", "c":
		return 2
	case "D", "d":
		return 3
	case "F", "f":
		return 4
	}
	return -1
}
