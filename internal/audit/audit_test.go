package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAudit(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Add("Set-Cookie", "session=private-value; Path=/")
		w.Header().Add("Set-Cookie", "analytics=other-secret")
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(http.StatusFound)
	}))
	defer server.Close()

	report, err := Run(context.Background(), Options{
		URL: server.URL + "/login?token=private-query", Authorized: true,
		SessionCookie: "session", Timeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if requests != 1 || report.HTTP != 302 || report.Cookies != 2 {
		t.Fatalf("unexpected result: requests=%d report=%+v", requests, report)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-value", "other-secret", "private-query", "/login"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("secret leaked into report")
		}
	}
	found := false
	for _, f := range report.Findings {
		if f.ID == "HJX-002" && f.Status == "observed" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing HttpOnly observation")
	}
}

func TestAuthorizationRequired(t *testing.T) {
	_, err := Run(context.Background(), Options{URL: "https://example.test", Timeout: time.Second})
	if err == nil {
		t.Fatal("expected authorization error")
	}
}
