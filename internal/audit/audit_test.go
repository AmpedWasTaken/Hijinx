package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAudit(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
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
	if requests.Load() != 1 || report.HTTP != 302 || report.Cookies != 2 {
		t.Fatalf("unexpected result: requests=%d report=%+v", requests.Load(), report)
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

func TestCookieAndHeaderPolicies(t *testing.T) {
	u, err := url.Parse("https://example.test")
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Add("Set-Cookie", "session=secret; Secure; HttpOnly; SameSite=Lax; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
	h.Set("Strict-Transport-Security", "max-age=0")
	h.Set("Cache-Control", "private, extension=\"x,no-store,y\"")
	r := Analyze(u, 200, h, Options{SessionCookie: "session", Sensitive: true})
	want := map[string]string{"HJX-001": "passed", "HJX-002": "passed", "HJX-003": "passed", "HJX-038": "review", "HJX-039": "review"}
	for _, f := range r.Findings {
		if state, ok := want[f.ID]; ok && state == f.Status {
			delete(want, f.ID)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing expected findings: %v", want)
	}
}

func TestHSTS(t *testing.T) {
	for _, value := range []string{"max-age=0", "max-age=-1", "max-age=42; max-age=0", "includeSubDomains", "max-age=+42"} {
		if positiveMaxAge(value) {
			t.Errorf("unexpected positive HSTS: %s", value)
		}
	}
	if !positiveMaxAge("max-age=31536000; includeSubDomains") {
		t.Fatal("expected positive max-age")
	}
}
