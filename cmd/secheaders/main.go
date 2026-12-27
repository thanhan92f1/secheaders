// Command secheaders checks HTTP security headers and grades them A-F.
package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"

	"github.com/thanhan92f1/secheaders/internal/cli"
)

// version is set at release time with -ldflags "-X main.version=v1.2.3".
var version = ""

func main() {
	cli.Version = resolveVersion()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// resolveVersion prefers the linker-provided version and falls back to the
// module version recorded by "go install module@version".
func resolveVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}
