package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/AmpedWasTaken/Hijinx/internal/audit"
)

func TestOutputFilters(t *testing.T) {
	findings := []audit.Finding{
		{ID: "one", Status: "observed", Severity: "medium", Title: "Missing attribute", Evidence: "attribute absent"},
		{ID: "two", Status: "review", Severity: "info", Title: "Review policy"},
		{ID: "three", Status: "skipped", Severity: "info", Title: "No evidence"},
	}
	var out bytes.Buffer
	var counts totals
	opts := outputOptions{min: "medium", fail: "medium", verbose: true}
	printFindings(&out, findings, opts, &counts)
	counts.summary(&out)
	if counts.exitCode() != 1 || counts.Hidden != 2 || counts.Skipped != 1 {
		t.Fatalf("unexpected totals: %+v", counts)
	}
	if !strings.Contains(out.String(), "attribute absent") || strings.Contains(out.String(), "Review policy") {
		t.Fatal("filter or verbose output did not work")
	}
}

func TestFailureThreshold(t *testing.T) {
	var counts totals
	opts := outputOptions{min: "info", fail: "medium"}
	counts.add(audit.Finding{Status: "review", Severity: "high"}, opts)
	counts.add(audit.Finding{Status: "observed", Severity: "low"}, opts)
	if counts.exitCode() != 0 {
		t.Fatal("unexpected failure")
	}
}
