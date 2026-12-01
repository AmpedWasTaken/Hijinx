package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/AmpedWasTaken/Hijinx/internal/audit"
)

func TestReportFormats(t *testing.T) {
	sections := []reportSection{{Entry: 2, Audit: audit.Report{
		HTTP: 200,
		Findings: []audit.Finding{
			{ID: "HJX-002", Status: "observed", Severity: "medium", Title: "HttpOnly absent"},
			{ID: "HJX-039", Status: "review", Severity: "info", Title: "Review cache"},
		},
	}}}
	var out bytes.Buffer
	if err := writeReport(&out, "markdown", "https://example.test", "offline", sections); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Capture entry 2") || !strings.Contains(out.String(), "Review cache") {
		t.Fatal("markdown omitted evidence")
	}
	out.Reset()
	if err := writeReport(&out, "sarif", "https://example.test", "offline", sections); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []sarifResult `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 || doc.Runs[0].Results[0].RuleID != "HJX-002" {
		t.Fatal("unexpected SARIF results")
	}
}
