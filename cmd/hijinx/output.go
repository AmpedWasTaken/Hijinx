package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/AmpedWasTaken/Hijinx/internal/audit"
)

type outputOptions struct {
	noColor bool
	verbose bool
	min     string
	fail    string
	format  string
}

func (o *outputOptions) bind(flags *flag.FlagSet) {
	flags.StringVar(&o.format, "format", "terminal", "output format: terminal, json, markdown, sarif")
	flags.BoolVar(&o.noColor, "no-color", false, "disable ANSI colors")
	flags.BoolVar(&o.verbose, "verbose", false, "show evidence and remediation")
	flags.StringVar(&o.min, "min-severity", "info", "minimum terminal severity: info, low, medium, high, critical")
	flags.StringVar(&o.fail, "fail-on", "", "exit 1 for observed findings at or above this severity")
}

func severity(s string) int {
	switch s {
	case "info":
		return 0
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return -1
	}
}

func (o outputOptions) valid() bool {
	return severity(o.min) >= 0 && (o.fail == "" || severity(o.fail) > 0) &&
		(o.format == "" || o.format == "terminal" || o.format == "json" || o.format == "markdown" || o.format == "sarif")
}

func useColor(out io.Writer, disabled bool) bool {
	f, ok := out.(*os.File)
	if !ok || disabled || os.Getenv("TERM") == "dumb" {
		return false
	}
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

type totals struct {
	Observed int
	Review   int
	Passed   int
	Skipped  int
	Other    int
	Hidden   int
	Failed   bool
}

func (t *totals) add(f audit.Finding, o outputOptions) {
	switch f.Status {
	case "observed":
		t.Observed++
		if o.fail != "" && severity(f.Severity) >= severity(o.fail) {
			t.Failed = true
		}
	case "review":
		t.Review++
	case "passed":
		t.Passed++
	case "skipped":
		t.Skipped++
	default:
		t.Other++
	}
	if severity(f.Severity) < severity(o.min) {
		t.Hidden++
	}
}

func printFindings(out io.Writer, findings []audit.Finding, o outputOptions, t *totals) {
	color := useColor(out, o.noColor)
	for _, f := range findings {
		t.add(f, o)
		if severity(f.Severity) < severity(o.min) {
			continue
		}
		status := fmt.Sprintf("%-8s", strings.ToUpper(f.Status))
		if color {
			code := "90"
			switch f.Status {
			case "observed":
				code = "33"
				if severity(f.Severity) >= severity("medium") {
					code = "31"
				}
			case "passed":
				code = "32"
			case "review":
				code = "36"
			}
			status = "\x1b[" + code + "m" + status + "\x1b[0m"
		}
		fmt.Fprintf(out, "  %-13s %s %-8s %s\n", f.ID, status, f.Severity, f.Title)
		if o.verbose {
			if f.Evidence != "" {
				fmt.Fprintln(out, "    Evidence: "+f.Evidence)
			}
			if f.Remediation != "" {
				fmt.Fprintln(out, "    Fix: "+f.Remediation)
			}
		}
	}
}

func (t totals) summary(out io.Writer) {
	fmt.Fprintf(out, "\n  Summary  %d observed | %d review | %d passed | %d skipped | %d other\n", t.Observed, t.Review, t.Passed, t.Skipped, t.Other)
	if t.Hidden > 0 {
		fmt.Fprintf(out, "  Filter   %d checks hidden by severity filter\n", t.Hidden)
	}
}

func (t totals) exitCode() int {
	if t.Failed {
		return 1
	}
	return 0
}
