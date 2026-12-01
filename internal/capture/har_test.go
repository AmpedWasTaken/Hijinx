package capture

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AmpedWasTaken/Hijinx/internal/audit"
)

func TestImport(t *testing.T) {
	data := `{"log":{"entries":[
		{"startedDateTime":"2020-01-01T00:00:00Z","request":{"url":"https://example.test/login?token=private-query"},"response":{"status":200,"headers":[{"name":"Set-Cookie","value":"session=private-cookie; Expires=Thu, 02 Jan 2020 00:00:00 GMT; Secure"}]}},
		{"startedDateTime":"2020-01-01T00:00:00Z","request":{"url":"https://other.test/"},"response":{"status":200,"headers":[{"name":"Set-Cookie","value":"session=private-other"}]}},
		{"request":{"url":"https://example.test/"},"response":{"status":0}}
	]}}`
	report, err := Import(strings.NewReader(data), "https://example.test:443", 0, audit.Options{SessionCookie: "session"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Entries != 3 || len(report.Responses) != 1 || report.Excluded != 1 || report.Unusable != 1 {
		t.Fatalf("unexpected coverage: %+v", report)
	}
	found := false
	for _, f := range report.Responses[0].Audit.Findings {
		if f.ID == "HJX-001" && f.Status == "passed" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected historical cookie evaluated at capture time")
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-", "/login", "other.test"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("unexpected capture data in report")
		}
	}
}

func TestImportInvalid(t *testing.T) {
	for _, origin := range []string{"", "https://example.test/path", "https://user:pass@example.test", "file:///tmp/x"} {
		if _, err := Import(strings.NewReader("{}"), origin, 0, audit.Options{}); err == nil {
			t.Fatal("invalid origin accepted")
		}
	}
	if _, err := Import(strings.NewReader("{}"), "https://example.test", 0, audit.Options{}); err == nil {
		t.Fatal("invalid HAR accepted")
	}
}
