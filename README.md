# secheaders

[![CI](https://github.com/thanhan92f1/secheaders/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/secheaders/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/thanhan92f1/secheaders.svg)](https://pkg.go.dev/github.com/thanhan92f1/secheaders)

Check HTTP security headers from the command line or CI, with concrete
findings, a transparent A-F grade, JSON and SARIF output, and no third-party
website involved.

```console
$ curl -sI https://legacy.example.com > headers.txt
$ secheaders --headers-file headers.txt
headers.txt
  status: 200
  grade: F (score 3/100)
  MEDIUM  -5   cookie-no-secure            Cookie PHPSESSID is not marked Secure
  MEDIUM  -5   csp-unsafe-eval             CSP allows eval()
                                           value: default-src 'self' 'unsafe-inline' 'unsafe-eval'; img-src *
  MEDIUM  -10  csp-unsafe-inline           CSP allows inline scripts
  MEDIUM  -15  framing-missing             Clickjacking protection is missing
  MEDIUM  -10  hsts-short-max-age          HSTS max-age is 3600 seconds (less than 180 days)
                                           value: max-age=3600
  MEDIUM  -10  xcto-missing                X-Content-Type-Options: nosniff is missing
  LOW     -5   server-version              Server header discloses a version
                                           value: nginx/1.18.0
  ...
```

## Why

Online graders such as securityheaders.com or Mozilla Observatory are great
for a one-off look, but teams want the same checks inside their pipelines:
on staging hosts that are not publicly reachable, on every deploy, failing
the build when a header regresses, and without sending their URLs to a third
party. secheaders is a single static binary (and a GitHub Action) for that:

* fetches one or more URLs, optionally following redirects, and checks that
  `http://` redirects to `https://`;
* analyses Strict-Transport-Security, Content-Security-Policy,
  X-Content-Type-Options, clickjacking protection (CSP `frame-ancestors` /
  X-Frame-Options), Referrer-Policy, Permissions-Policy, COOP/COEP/CORP,
  cookie flags (Secure, HttpOnly, SameSite, `__Host-`/`__Secure-` prefixes),
  version disclosure (Server, X-Powered-By, ...), deprecated
  X-XSS-Protection and CORS misconfigurations (wildcard with credentials,
  `null`, reflected arbitrary origins);
* reports specific findings, e.g. "HSTS max-age is 86400 seconds (less than
  180 days)" or "CSP allows inline scripts";
* grades A-F with a documented, fixed penalty per finding (below);
* prints text, JSON or SARIF 2.1.0, so results appear in GitHub code
  scanning;
* exits non-zero when a grade is below `--min-grade`;
* works offline on saved headers (`curl -sI` output).

## Install

Download a binary from the
[releases page](https://github.com/thanhan92f1/secheaders/releases) and
verify it with `sha256sum --check --ignore-missing SHA256SUMS`, or:

```sh
go install github.com/thanhan92f1/secheaders/cmd/secheaders@latest
```

## Usage

```text
secheaders [flags] URL...
secheaders [flags] --headers-file FILE...
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-f`, `--format` | `text` | `text`, `json` or `sarif` |
| `--min-grade G` | | exit 1 if any target grades below G (A, B, C, D, F) |
| `--sarif FILE` | | additionally write SARIF to FILE |
| `--headers-file FILE` | | analyse saved response headers; `-` reads stdin; repeatable |
| `--plain-http` | off | treat saved headers as received over plain HTTP (default: HTTPS) |
| `--follow` | `true` | follow redirects (up to 10) and grade the final response; `--follow=false` grades the first response |
| `--check-http-redirect` | `true` | also request the `http://` URL and check that it redirects to `https://` |
| `--cors-probe` | `true` | send `Origin: https://secheaders-probe.invalid` to detect reflected origins |
| `--insecure` | off | skip TLS certificate verification (staging hosts) |
| `--timeout` | `15s` | per-request timeout |
| `--version` | | print the version |

Flags may come before or after the URLs. Exit status: `0` all good, `1`
some grade below `--min-grade`, `2` usage error or a target could not be
fetched/read (the other targets are still reported).

Requests are plain `GET`s with a `secheaders/<version>` User-Agent; response
bodies are discarded after at most 64 KiB.

### Examples

```sh
# Fail a deploy job if the grade drops below B
secheaders --min-grade B https://staging.example.com https://example.com/login

# Machine-readable output
secheaders -f json https://example.com | jq '.results[] | {target, grade, score}'

# Offline: analyse headers captured earlier (redirect chains are fine, the last response is used)
curl -sIL https://example.com > headers.txt
secheaders --headers-file headers.txt

# Check your own handler in tests, without a network
curl -sI http://localhost:8080/ | secheaders --plain-http --headers-file -
```

## GitHub Action

The repository is also a composite action that downloads the release binary
(verifying it against `SHA256SUMS`) and runs it:

```yaml
name: security headers
on:
  schedule: [{ cron: "0 6 * * 1" }]
  workflow_dispatch:

permissions:
  contents: read
  security-events: write   # only needed for the SARIF upload

jobs:
  headers:
    runs-on: ubuntu-latest
    steps:
      - uses: thanhan92f1/secheaders@v0.1.0
        with:
          urls: https://example.com https://example.com/login
          min-grade: B
          sarif-file: secheaders.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: secheaders.sarif
          category: secheaders
```

| Input | Default | Meaning |
| --- | --- | --- |
| `urls` | | whitespace-separated URLs |
| `headers-files` | | whitespace-separated saved header files (offline) |
| `min-grade` | | fail the step below this grade |
| `format` | `text` | output printed to the log |
| `sarif-file` | | also write SARIF to this path |
| `args` | | extra flags, e.g. `--follow=false --timeout 30s` |
| `version` | the action's tag, else latest | release to download, or `source` to build with Go from the action checkout |

Output `exit-code` holds the exit status. The action runs on Linux (x64,
arm64), macOS (x64, arm64) and Windows (x64) runners.

In SARIF output every penalised finding becomes a result whose location is
the checked URL (or header file). Informational findings are omitted.
Severities map to SARIF levels (high = error, medium = warning, low = note)
and to `security-severity` 7.5 / 5.0 / 3.0.

## Scoring

Every target starts at 100 points. Each finding subtracts the fixed penalty
of its rule; all cookie findings of one response together cost at most 20
points. The score is floored at 0 and graded **A** >= 90, **B** >= 80,
**C** >= 70, **D** >= 60, **F** below 60. Informational findings cost
nothing.

| Rule | Severity | Penalty | Fires when |
| --- | --- | ---: | --- |
| `plain-http` | high | 30 | the analysed response was not received over HTTPS |
| `http-not-redirected` | medium | 10 | the `http://` URL answers without redirecting to `https://` |
| `hsts-missing` | high | 20 | no Strict-Transport-Security on an HTTPS response |
| `hsts-invalid` | high | 20 | HSTS without a valid `max-age`, or `max-age=0` |
| `hsts-short-max-age` | medium | 10 | `max-age` below 15552000 (180 days) |
| `hsts-preload-invalid` | medium | 5 | `preload` without `max-age` >= 31536000 and `includeSubDomains` |
| `hsts-no-include-subdomains` | info | 0 | no `includeSubDomains` (needed for preload) |
| `csp-missing` | high | 20 | no Content-Security-Policy |
| `csp-report-only` | medium | 15 | only Content-Security-Policy-Report-Only is sent |
| `csp-no-script-restriction` | medium | 10 | neither `script-src` nor `default-src` |
| `csp-unsafe-inline` | medium | 10 | scripts allow `'unsafe-inline'` without nonce/hash/`'strict-dynamic'` |
| `csp-unsafe-eval` | medium | 5 | scripts allow `'unsafe-eval'` |
| `csp-wildcard-source` | medium | 10 | scripts allow `*`, `http:`, `https:`, `data:`, `blob:` (unless `'strict-dynamic'`) |
| `csp-object-src` | low | 5 | effective `object-src` is not `'none'` |
| `csp-base-uri` | low | 5 | no `base-uri` |
| `xcto-missing` | medium | 10 | X-Content-Type-Options is not `nosniff` |
| `framing-missing` | medium | 15 | neither CSP `frame-ancestors` nor X-Frame-Options |
| `xfo-allow-from` | medium | 10 | X-Frame-Options `ALLOW-FROM` (ignored by browsers) without `frame-ancestors` |
| `xfo-invalid` | medium | 10 | other invalid X-Frame-Options without `frame-ancestors` |
| `referrer-policy-missing` | low | 5 | no Referrer-Policy |
| `referrer-policy-unsafe` | medium | 10 | effective policy `unsafe-url` or `no-referrer-when-downgrade` |
| `referrer-policy-invalid` | low | 5 | no recognised Referrer-Policy token |
| `permissions-policy-missing` | low | 5 | no Permissions-Policy |
| `feature-policy-deprecated` | info | 0 | Feature-Policy is sent |
| `coop-missing` | low | 3 | no Cross-Origin-Opener-Policy |
| `coop-invalid` | low | 2 | unknown COOP value |
| `coep-missing` | info | 0 | no Cross-Origin-Embedder-Policy |
| `coep-invalid` | low | 2 | unknown COEP value |
| `corp-missing` | info | 0 | no Cross-Origin-Resource-Policy |
| `corp-invalid` | low | 2 | unknown CORP value |
| `xxss-enabled` | low | 5 | X-XSS-Protection is anything but `0` |
| `server-version` | low | 5 | Server contains a version number |
| `powered-by` | low | 5 | X-Powered-By, X-AspNet-Version, X-AspNetMvc-Version or X-Runtime-Version is sent |
| `cookie-no-secure` | medium | 5 | a cookie on an HTTPS response lacks `Secure` |
| `cookie-no-httponly` | low | 2 | a cookie lacks `HttpOnly` |
| `cookie-no-samesite` | low | 2 | a cookie lacks `SameSite` |
| `cookie-samesite-none-insecure` | medium | 5 | `SameSite=None` without `Secure` |
| `cookie-prefix-invalid` | medium | 5 | `__Secure-`/`__Host-` prefix rules violated |
| `cors-wildcard-credentials` | high | 20 | `Access-Control-Allow-Origin: *` with `Allow-Credentials: true` |
| `cors-reflected-credentials` | high | 25 | the probe Origin is reflected with credentials allowed |
| `cors-reflected-origin` | low | 3 | the probe Origin is reflected without credentials |
| `cors-null-origin` | medium | 10 | `Access-Control-Allow-Origin: null` |

The weights are opinions, not a standard; they favour the protections with
the largest real-world impact (TLS, HSTS, CSP, framing). A test keeps this
table in sync with the code.

## Library

```go
import "github.com/thanhan92f1/secheaders"

res, err := secheaders.NewChecker(false).Check(ctx, "https://example.com")
fmt.Println(res.Grade, res.Score)

// Or analyse headers you already have, e.g. from an httptest.ResponseRecorder:
findings, score, grade := secheaders.Analyze(secheaders.Input{Header: rec.Header(), HTTPS: true})
```

## Limitations

* Only response headers are analysed, not HTML `<meta http-equiv>` tags.
* CSP analysis covers the common weaknesses listed above; it is not a full
  CSP evaluator (no per-host allow-list analysis, no `script-src-attr`).
* Only the first Strict-Transport-Security header is considered, as browsers
  do.
* The CORS probe sends one fixed Origin; endpoints that only answer
  preflight (`OPTIONS`) requests or allow-list by pattern are not
  exercised.
* Saved headers are assumed to come from HTTPS unless `--plain-http` is
  given, and the HTTP to HTTPS redirect check is not available offline.
* Headers that are only relevant for some responses (CORP, COEP) are
  informational; grade the URLs that matter (pages, APIs) separately.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see
[SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
