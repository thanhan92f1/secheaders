# Contributing

Thanks for your interest in secheaders.

## Ground rules

* No third-party dependencies unless there is a very strong reason.
* Use `example.com`/`example.org` and documentation addresses
  (`192.0.2.0/24`, `2001:db8::/32`) in tests and docs.
* A new check is a new rule in `rules.go` with a severity, a fixed penalty,
  a title and help text, plus a row in the README scoring table. A test
  fails if the table and the code disagree. Changing a penalty changes the
  grades users depend on, so explain why in the pull request.
* Every behaviour change needs a test.

## Development

```sh
go vet ./...
go test -race ./...
go test ./internal/cli -update   # accept intended changes to golden files
golangci-lint run
```

CI runs vet and race-enabled tests on Linux and Windows with Go 1.22, 1.23
and stable, a cross-build of every release target (including macOS), and
also golangci-lint, shellcheck, the GitHub Action on Linux and Windows and a
gitleaks scan.

## Pull requests

Keep pull requests focused, describe the motivation, and update
`CHANGELOG.md` under "Unreleased".
