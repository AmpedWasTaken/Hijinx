package capture

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AmpedWasTaken/Hijinx/internal/audit"
)

func TestCompare(t *testing.T) {
	data := `{"log":{"entries":[
		{"startedDateTime":"2026-01-01T00:00:00Z","request":{"url":"https://example.test/a?token=private-query"},"response":{"status":200,"headers":[{"name":"Set-Cookie","value":"session=private-cookie; Secure; HttpOnly; SameSite=Lax"}]}},
		{"startedDateTime":"2026-01-01T00:01:00Z","request":{"url":"https://example.test/b"},"response":{"status":200,"headers":[{"name":"Set-Cookie","value":"session=; Max-Age=0; Path=/"}]}},
		{"startedDateTime":"2026-01-01T00:02:00Z","request":{"url":"https://other.test/"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html"}]}}
	]}}`
	opts := audit.Options{SessionCookie: "session"}
	r, err := Compare(strings.NewReader(data), "https://example.test", 1, 2, opts)
	if err != nil {
		t.Fatal(err)
	}
	if r.Before.Cookie != "issuance_observed" || r.After.Cookie != "expiration_observed" {
		t.Fatalf("unexpected cookie states: %+v", r)
	}
	raw, err := json.Marshal(r)
	if err != nil || strings.Contains(string(raw), "private-") {
		t.Fatal("sensitive input leaked")
	}
	if _, err := Compare(strings.NewReader(data), "https://example.test", 1, 3, opts); err == nil {
		t.Fatal("cross-origin comparison accepted")
	}
	if _, err := Compare(strings.NewReader(data), "https://example.test", 2, 1, opts); err == nil {
		t.Fatal("reversed entry indices accepted")
	}
}
