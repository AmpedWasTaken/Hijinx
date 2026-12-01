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

func runImport(args []string, out, stderr io.Writer) int {
	flags := flag.NewFlagSet("import", flag.ContinueOnError)
	flags.SetOutput(stderr)
	file := flags.String("file", "", "HAR file or - for stdin")
	origin := flags.String("origin", "", "exact HTTP(S) origin to analyze")
	entry := flags.Int("entry", 0, "one-based HAR entry index (0 for all)")
	asJSON := flags.Bool("json", false, "emit JSON only")
	var output outputOptions
	output.bind(flags)
	var opts audit.Options
	flags.StringVar(&opts.SessionCookie, "session-cookie", "", "name of a known authentication cookie")
	flags.BoolVar(&opts.Sensitive, "sensitive", false, "mark selected responses sensitive for cache review")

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
	if *asJSON && output.format == "terminal" {
		output.format = "json"
	}
	if !output.valid() || (*asJSON && output.format != "json") {
		fmt.Fprintln(stderr, "invalid output format, severity filter or failure threshold")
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

	report, err := capture.Import(input, *origin, *entry, opts)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	var counts totals
	if output.format == "markdown" || output.format == "sarif" {
		sections := make([]reportSection, 0, len(report.Responses))
		for _, response := range report.Responses {
			sections = append(sections, reportSection{Entry: response.Entry, Audit: response.Audit})
			for _, f := range response.Audit.Findings {
				counts.add(f, output)
			}
		}
		limitation := fmt.Sprintf("%s Entries: %d total, %d analyzed, %d excluded, %d unusable.", report.Limitation, report.Entries, len(report.Responses), report.Excluded, report.Unusable)
		if err := writeReport(out, output.format, report.Origin, limitation, sections); err != nil {
			return 2
		}
	} else if output.format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return 2
		}
		for _, response := range report.Responses {
			for _, f := range response.Audit.Findings {
				counts.add(f, output)
			}
		}
	} else {
		banner(out, useColor(out, output.noColor))
		fmt.Fprintf(out, "  Origin   %s\n  Entries  %d | %d analyzed | %d excluded | %d unusable\n\n", report.Origin, report.Entries, len(report.Responses), report.Excluded, report.Unusable)
		for _, response := range report.Responses {
			fmt.Fprintf(out, "  Entry %d | HTTP %d | Cookies %d\n", response.Entry, response.Audit.HTTP, response.Audit.Cookies)
			printFindings(out, response.Audit.Findings, output, &counts)
			fmt.Fprintln(out)
		}
		counts.summary(out)
		fmt.Fprintln(out, "  "+report.Limitation)
	}
	if len(report.Responses) == 0 {
		return 3
	}
	return counts.exitCode()
}
