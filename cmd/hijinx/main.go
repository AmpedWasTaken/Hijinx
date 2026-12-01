package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/AmpedWasTaken/Hijinx/internal/audit"
)

const version = "0.1.0-dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func banner(out io.Writer, color bool) {
	if color {
		fmt.Fprintln(out, "\n  \x1b[1;38;2;167;139;250m][\x1b[0m  \x1b[1;97mHIJINX\x1b[0m")
	} else {
		fmt.Fprintln(out, "\n  ][  HIJINX")
	}
	fmt.Fprintln(out, "  HTTP Session Security Auditor")
	fmt.Fprintln(out)
}

func run(ctx context.Context, args []string, out, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		banner(out, false)
		fmt.Fprintln(out, "  Usage: hijinx audit --url URL --authorized")
		fmt.Fprintln(out, "         hijinx jwt --file PATH")
		fmt.Fprintln(out, "         hijinx import --file PATH --origin URL")
		fmt.Fprintln(out, "         hijinx compare --file PATH --origin URL --before N --after N --session-cookie NAME")
		fmt.Fprintln(out, "  Run a command with --help for options.")
		return 0
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Fprintln(out, version)
		return 0
	}
	if args[0] == "jwt" {
		return runJWT(args[1:], out, stderr)
	}
	if args[0] == "import" {
		return runImport(args[1:], out, stderr)
	}
	if args[0] == "compare" {
		return runCompare(args[1:], out, stderr)
	}
	if args[0] != "audit" {
		fmt.Fprintln(stderr, "unknown command; use hijinx help")
		return 2
	}

	var opts audit.Options
	flags := flag.NewFlagSet("audit", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.URL, "url", "", "HTTP(S) URL to inspect")
	flags.BoolVar(&opts.Authorized, "authorized", false, "confirm permission for one GET request")
	flags.StringVar(&opts.SessionCookie, "session-cookie", "", "name of a known authentication cookie")
	flags.BoolVar(&opts.Sensitive, "sensitive", false, "mark response as sensitive for cache policy review")
	flags.DurationVar(&opts.Timeout, "timeout", 10*time.Second, "request timeout (max 30s)")
	asJSON := flags.Bool("json", false, "emit JSON only")
	noColor := flags.Bool("no-color", false, "disable ANSI colors")

	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "unexpected positional argument")
		return 2
	}

	report, err := audit.Run(ctx, opts)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return 2
		}
		return 0
	}

	info, err := os.Stdout.Stat()
	_, envNoColor := os.LookupEnv("NO_COLOR")
	banner(out, !*noColor && !envNoColor && err == nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb")
	fmt.Fprintf(out, "  Origin   %s\n  Version  %s\n  HTTP     %d\n  Cookies  %d\n\n", report.Origin, version, report.HTTP, report.Cookies)
	for _, f := range report.Findings {
		fmt.Fprintf(out, "  %-13s %-8s %-6s %s\n", f.ID, f.Status, f.Severity, f.Title)
	}
	fmt.Fprintln(out, "\n  One response inspected. No server-side session behavior verified.")
	return 0
}
