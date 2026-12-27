// Package cli implements the secheaders command line interface.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/thanhan92f1/secheaders"
)

// Exit codes.
const (
	ExitOK       = 0 // every target checked, grades at or above --min-grade
	ExitLowGrade = 1 // at least one grade below --min-grade
	ExitError    = 2 // usage error or a target could not be checked
)

// Version is printed by --version and embedded in JSON/SARIF output.
var Version = "dev"

const usageText = `Usage: secheaders [flags] URL...
       secheaders [flags] --headers-file FILE...

Check HTTP security headers of each URL and grade them A-F. With
--headers-file, analyse saved response headers (e.g. "curl -sI" output)
without network access.

Flags:
`

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

type options struct {
	format      string
	sarifFile   string
	minGrade    string
	headerFiles stringList
	plainHTTP   bool
	follow      bool
	checkHTTP   bool
	corsProbe   bool
	insecure    bool
	timeout     time.Duration
	version     bool
}

// target is one thing to check together with its outcome.
type target struct {
	name   string
	result *secheaders.Result
	err    error
}

// Run executes the command and returns the exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var opt options
	fs := flag.NewFlagSet("secheaders", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usageText)
		fs.PrintDefaults()
		fmt.Fprint(stderr, "\nExit status: 0 ok, 1 grade below --min-grade, 2 error.\n")
	}
	fs.StringVar(&opt.format, "format", "text", "output `format`: text, json or sarif")
	fs.StringVar(&opt.format, "f", "text", "shorthand for --format")
	fs.StringVar(&opt.sarifFile, "sarif", "", "also write SARIF 2.1.0 to `FILE` (for GitHub code scanning)")
	fs.StringVar(&opt.minGrade, "min-grade", "", "exit 1 if any target grades below `GRADE` (A, B, C, D or F)")
	fs.Var(&opt.headerFiles, "headers-file", "analyse saved response headers from `FILE` (\"-\" for stdin; repeatable)")
	fs.BoolVar(&opt.plainHTTP, "plain-http", false, "treat --headers-file input as received over plain HTTP instead of HTTPS")
	fs.BoolVar(&opt.follow, "follow", true, "follow redirects and analyse the final response")
	fs.BoolVar(&opt.checkHTTP, "check-http-redirect", true, "also request http:// and check that it redirects to https://")
	fs.BoolVar(&opt.corsProbe, "cors-probe", true, "send an Origin header to detect reflected CORS origins")
	fs.BoolVar(&opt.insecure, "insecure", false, "do not verify TLS certificates")
	fs.DurationVar(&opt.timeout, "timeout", 15*time.Second, "timeout per request")
	fs.BoolVar(&opt.version, "version", false, "print version and exit")

	urls, err := parseInterspersed(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitError
	}
	if opt.version {
		fmt.Fprintf(stdout, "secheaders %s\n", Version)
		return ExitOK
	}
	if err := opt.validate(urls); err != nil {
		fmt.Fprintf(stderr, "secheaders: %v\nRun 'secheaders -h' for usage.\n", err)
		return ExitError
	}

	var targets []target
	for _, name := range opt.headerFiles {
		targets = append(targets, checkFile(name, stdin, !opt.plainHTTP))
	}
	if len(urls) > 0 {
		c := secheaders.NewChecker(opt.insecure)
		c.Client.Timeout = opt.timeout
		c.FollowRedirects = opt.follow
		c.CheckHTTPRedirect = opt.checkHTTP
		if !opt.corsProbe {
			c.ProbeOrigin = ""
		}
		c.UserAgent = "secheaders/" + Version + " (+https://github.com/thanhan92f1/secheaders)"
		for _, u := range urls {
			res, err := c.Check(ctx, u)
			targets = append(targets, target{name: u, result: res, err: err})
		}
	}

	switch opt.format {
	case "json":
		err = writeJSON(stdout, targets)
	case "sarif":
		err = writeSARIF(stdout, targets)
	default:
		err = writeText(stdout, targets)
	}
	if err == nil && opt.sarifFile != "" {
		err = writeSARIFFile(opt.sarifFile, targets)
	}
	if err != nil {
		fmt.Fprintf(stderr, "secheaders: writing output: %v\n", err)
		return ExitError
	}

	code := ExitOK
	minRank := secheaders.GradeRank(opt.minGrade)
	for _, t := range targets {
		if t.err != nil {
			fmt.Fprintf(stderr, "secheaders: %s: %v\n", t.name, t.err)
			code = ExitError
			continue
		}
		if opt.minGrade != "" && secheaders.GradeRank(t.result.Grade) > minRank && code == ExitOK {
			code = ExitLowGrade
		}
	}
	if code == ExitLowGrade {
		fmt.Fprintf(stderr, "secheaders: grade below minimum %s\n", strings.ToUpper(opt.minGrade))
	}
	return code
}

func (o *options) validate(urls []string) error {
	switch o.format {
	case "text", "json", "sarif":
	default:
		return fmt.Errorf("unknown format %q (want text, json or sarif)", o.format)
	}
	if o.minGrade != "" && secheaders.GradeRank(o.minGrade) < 0 {
		return fmt.Errorf("invalid --min-grade %q (want A, B, C, D or F)", o.minGrade)
	}
	if len(urls) == 0 && len(o.headerFiles) == 0 {
		return errors.New("no URL or --headers-file given")
	}
	stdinUses := 0
	for _, f := range o.headerFiles {
		if f == "-" {
			stdinUses++
		}
	}
	if stdinUses > 1 {
		return errors.New("standard input can only be used once")
	}
	if o.timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	return nil
}

func checkFile(name string, stdin io.Reader, https bool) target {
	t := target{name: name}
	var r io.Reader = stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			t.err = err
			return t
		}
		defer f.Close()
		r = f
	} else {
		t.name = "<stdin>"
	}
	status, header, err := secheaders.ParseHeaders(r)
	if err != nil {
		t.err = err
		return t
	}
	t.result = secheaders.AnalyzeHeaders(t.name, status, header, https)
	return t
}

// parseInterspersed allows flags after positional arguments. Everything
// after "--" is positional.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for i, a := range args {
		if a == "--" {
			rest = args[i+1:]
			args = args[:i]
			break
		}
	}
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	return append(pos, rest...), nil
}
