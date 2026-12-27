# Security policy

## Supported versions

Only the latest released minor version receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/secheaders/security/advisories/new)
("Report a vulnerability" on the Security tab). Do not open a public issue
for security problems.

Please include the secheaders version, the command line and, if possible, a
saved header file (`curl -sI` output) that reproduces the problem, with real
host names replaced by `example.com`.

secheaders processes responses from servers it does not control. Crashes,
hangs, unbounded memory use and terminal escape injection through header
values are security issues. So are findings that are missing, wrong or
falsely reassuring for a header that weakens security.
