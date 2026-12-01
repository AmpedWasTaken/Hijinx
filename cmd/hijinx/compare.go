package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/AmpedWasTaken/Hijinx/internal/audit"
	"github.com/AmpedWasTaken/Hijinx/internal/capture"
)

func runCompare(args []string, out, stderr io.Writer) int {
	flags := flag.NewFlagSet("compare", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("file", "", "HAR file or - for stdin")
	origin := flags.String("origin", "", "exact HTTP(S) origin")
	before := flags.Int("before", 0, "earlier one-based entry index")
	after := flags.Int("after", 0, "later one-based entry index")
	asJSON := flags.Bool("json", false, "emit JSON only")
	noColor := flags.Bool("no-color", false, "disable ANSI colors")
	var opts audit.Options
	flags.StringVar(&opts.SessionCookie, "session-cookie", "", "name of known authentication cookie")
	flags.BoolVar(&opts.Sensitive, "sensitive", false, "mark both responses sensitive for cache review")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *file == "" || *origin == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "provide --file PATH and --origin URL")
		return 2
	}
	var input io.Reader = os.Stdin
	if *file != "-" {
		f, err := os.Open(*file)
		if err != nil {
			fmt.Fprintln(stderr, "cannot open capture")
			return 2
		}
		defer f.Close()
		input = f
	}

	report, err := capture.Compare(input, *origin, *before, *after, opts)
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

	banner(out, useColor(out, *noColor))
	fmt.Fprintf(out, "  Origin   %s\n", report.Origin)
	fmt.Fprintf(out, "  Before   entry %d | HTTP %d | %s\n", report.Before.Entry, report.Before.HTTP, report.Before.Cookie)
	fmt.Fprintf(out, "  After    entry %d | HTTP %d | %s\n\n", report.After.Entry, report.After.HTTP, report.After.Cookie)
	for _, change := range report.Changes {
		fmt.Fprintf(out, "  %-13s %s: %s -> %s\n", change.ID, change.Title, change.Before, change.After)
	}
	if len(report.Changes) == 0 {
		fmt.Fprintln(out, "  No changes in comparable response metadata observed.")
	}
	fmt.Fprintln(out, "\n  "+report.Limitation)
	return 0
}
