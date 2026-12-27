# secheaders

Check HTTP security headers from the command line or in CI, with concrete
findings and a transparent A-F grade.

> Status: early development. The first release will be v0.1.0.

## Why

Online graders such as securityheaders.com or Mozilla Observatory are great
for a one-off look. Teams also want the same checks inside their pipelines:
on staging hosts that are not publicly reachable, on every deploy, failing
the build when a header regresses, and without sending their URLs to a third
party. secheaders aims to be a single static binary and a GitHub Action for
that. It will check HSTS, CSP, X-Content-Type-Options, clickjacking
protection, Referrer-Policy, Permissions-Policy, COOP/COEP/CORP, cookie
flags, version disclosure and CORS, and print text, JSON or SARIF.

## License

MIT, see [LICENSE](LICENSE).
