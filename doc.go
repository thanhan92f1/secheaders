// Package secheaders analyses HTTP response headers for security problems
// and grades them from A to F.
//
// The analysis is pure: [Analyze] takes headers plus a few facts about how
// the response was obtained and returns findings, a score and a grade, so it
// can be used on saved responses ([ParseHeaders]) or inside tests of your
// own HTTP handlers. [Checker] adds fetching with redirect handling, an
// HTTP to HTTPS redirect check and a CORS origin-reflection probe.
//
// Scoring is deliberately simple and transparent: every finding has a fixed
// penalty taken from its [Rule]; the score is 100 minus the penalties
// (cookie penalties are capped at [CookiePenaltyCap]), floored at 0, and
// [Grade] maps it to a letter.
package secheaders
