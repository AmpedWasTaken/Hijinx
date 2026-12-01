package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/AmpedWasTaken/Hijinx/internal/audit"
)

type reportSection struct {
	Entry int
	Audit audit.Report
}

func writeReport(out io.Writer, format, origin, limitation string, sections []reportSection) error {
	switch format {
	case "markdown":
		var b strings.Builder
		fmt.Fprintf(&b, "# Hijinx audit\n\nOrigin: %s\n\nVersion: %s\n\n", markdown(origin), version)
		for _, s := range sections {
			if s.Entry > 0 {
				fmt.Fprintf(&b, "## Capture entry %d\n\n", s.Entry)
			} else {
				b.WriteString("## HTTP response\n\n")
			}
			fmt.Fprintf(&b, "HTTP status: %d | Set-Cookie headers: %d\n\n", s.Audit.HTTP, s.Audit.Cookies)
			b.WriteString("| ID | Status | Severity | Check | Evidence | Remediation |\n| --- | --- | --- | --- | --- | --- |\n")
			for _, f := range s.Audit.Findings {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", markdown(f.ID), markdown(f.Status), markdown(f.Severity), markdown(f.Title), markdown(f.Evidence), markdown(f.Remediation))
			}
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "## Limitations\n\n%s\n", markdown(limitation))
		_, err := io.WriteString(out, b.String())
		return err
	case "sarif":
		return writeSARIF(out, origin, limitation, sections)
	default:
		return fmt.Errorf("unsupported report format")
	}
}

func markdown(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\\", "\\\\", "|", "\\|", "\r", " ", "\n", " ", "[", "\\[", "]", "\\]", "`", "\\`", "*", "\\*", "_", "\\_").Replace(s)
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID string `json:"id"`
}

type sarifResult struct {
	RuleID     string            `json:"ruleId"`
	Level      string            `json:"level"`
	Message    sarifMessage      `json:"message"`
	Properties map[string]string `json:"properties"`
}

func writeSARIF(out io.Writer, origin, limitation string, sections []reportSection) error {
	rules := []sarifRule{}
	results := []sarifResult{}
	seen := map[string]bool{}
	for _, s := range sections {
		for _, f := range s.Audit.Findings {
			if f.Status != "observed" || severity(f.Severity) <= 0 {
				continue
			}
			if !seen[f.ID] {
				rules = append(rules, sarifRule{ID: f.ID})
				seen[f.ID] = true
			}
			level := "note"
			if severity(f.Severity) >= severity("medium") {
				level = "warning"
			}
			if severity(f.Severity) >= severity("high") {
				level = "error"
			}
			props := map[string]string{
				"severity":    f.Severity,
				"status":      f.Status,
				"origin":      origin,
				"evidence":    f.Evidence,
				"remediation": f.Remediation,
			}
			if s.Entry > 0 {
				props["captureEntry"] = fmt.Sprint(s.Entry)
			}
			results = append(results, sarifResult{RuleID: f.ID, Level: level, Message: sarifMessage{Text: f.Title}, Properties: props})
		}
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":       map[string]any{"driver": map[string]any{"name": "Hijinx", "version": version, "rules": rules}},
			"results":    results,
			"properties": map[string]string{"origin": origin, "limitation": limitation},
		}},
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
