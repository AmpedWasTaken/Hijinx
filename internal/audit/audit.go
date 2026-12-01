package audit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Finding struct {
	ID          string `json:"id"`
	Status      string `json:"status"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Evidence    string `json:"evidence,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

type Report struct {
	Schema   int       `json:"schema"`
	Origin   string    `json:"origin"`
	HTTP     int       `json:"http_status"`
	Cookies  int       `json:"cookies_observed"`
	Findings []Finding `json:"findings"`
}

type Options struct {
	URL           string
	Authorized    bool
	SessionCookie string
	Sensitive     bool
	Timeout       time.Duration
}

func Run(ctx context.Context, opts Options) (Report, error) {
	var report Report
	if !opts.Authorized {
		return report, errors.New("use --authorized to confirm permission to request this URL")
	}
	u, err := url.Parse(opts.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" ||
		(u.Scheme != "https" && u.Scheme != "http") {
		return report, errors.New("expected an HTTP(S) URL without credentials or fragment")
	}
	if opts.Timeout <= 0 || opts.Timeout > 30*time.Second {
		return report, errors.New("timeout must be between 0 and 30 seconds")
	}

	transport := &http.Transport{
		MaxResponseHeaderBytes: 64 << 10,
		DisableKeepAlives:      true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   opts.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return report, errors.New("invalid request URL")
	}
	req.Header.Set("User-Agent", "Hijinx")
	resp, err := client.Do(req)
	if err != nil {
		return report, errors.New("HTTP request failed; check connectivity, TLS and timeout")
	}
	defer resp.Body.Close()

	return Analyze(u, resp.StatusCode, resp.Header, opts), nil
}

// Analyze only response metadata; cookie values and URLs with paths are never reported.
func Analyze(u *url.URL, status int, headers http.Header, opts Options) Report {
	r := Report{Schema: 1, Origin: u.Scheme + "://" + u.Host, HTTP: status, Findings: []Finding{}}
	add := func(id, state, severity, title, evidence, remedy string) {
		r.Findings = append(r.Findings, Finding{id, state, severity, title, evidence, remedy})
	}

	if u.Scheme == "http" {
		add("HJX-037", "observed", "info", "Response retrieved over HTTP", "scheme=http", "Use HTTPS for authentication and sensitive responses.")
	} else if headers.Get("Strict-Transport-Security") == "" {
		add("HJX-038", "observed", "low", "HSTS header absent", "Strict-Transport-Security absent", "Consider HSTS on HTTPS responses after evaluating deployment requirements.")
	} else {
		add("HJX-038", "observed", "info", "HSTS header present", "Strict-Transport-Security present", "")
	}

	if opts.Sensitive {
		noStore := false
		for _, line := range headers.Values("Cache-Control") {
			for _, directive := range strings.Split(line, ",") {
				if strings.EqualFold(strings.TrimSpace(directive), "no-store") {
					noStore = true
				}
			}
		}
		if !noStore {
			add("HJX-039", "review", "info", "Sensitive response has no explicit no-store directive", "operator marked response sensitive", "Review caching requirements for this response.")
		} else {
			add("HJX-039", "passed", "info", "Explicit no-store directive present", "Cache-Control: no-store", "")
		}
	} else {
		add("HJX-039", "skipped", "info", "Sensitive response cache policy", "response not marked sensitive", "")
	}

	matched := 0
	for _, line := range headers.Values("Set-Cookie") {
		r.Cookies++
		c, err := http.ParseSetCookie(line)
		if err != nil {
			add("HJX-012", "observed", "info", "Malformed Set-Cookie header", "cookie parser rejected header; value omitted", "Review cookie syntax.")
			continue
		}
		if c.Name != opts.SessionCookie || opts.SessionCookie == "" {
			continue
		}
		matched++
		if c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(time.Now())) {
			add("HJX-007", "review", "info", "Session cookie appears to be expiring", "deletion or expiration attributes present", "")
			continue
		}
		evidence := fmt.Sprintf("selected session cookie #%d", matched)
		check := func(id, title, remedy string, ok bool) {
			if ok {
				add(id, "passed", "info", title+" present", evidence, "")
			} else {
				add(id, "observed", "medium", title+" absent", evidence, remedy)
			}
		}
		check("HJX-001", "Secure attribute", "Set Secure on authentication cookies.", c.Secure)
		check("HJX-002", "HttpOnly attribute", "Set HttpOnly on authentication cookies unless script access is required.", c.HttpOnly)
		if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode {
			add("HJX-003", "review", "info", "SameSite not explicitly recognized", evidence, "Review SameSite requirements and browser defaults.")
		}
		if c.SameSite == http.SameSiteNoneMode && !c.Secure {
			add("HJX-004", "observed", "medium", "SameSite=None without Secure", evidence, "Use Secure with SameSite=None.")
		}
		if strings.HasPrefix(c.Name, "__Host-") && (!c.Secure || c.Path != "/" || c.Domain != "") {
			add("HJX-008", "observed", "info", "Invalid __Host- cookie attributes", evidence, "Use Secure, Path=/ and no Domain attribute.")
		}
		if strings.HasPrefix(c.Name, "__Secure-") && !c.Secure {
			add("HJX-009", "observed", "info", "Invalid __Secure- cookie attributes", evidence, "Use Secure on __Secure- cookies.")
		}
	}
	if matched == 0 {
		add("HJX-COOKIE", "skipped", "info", "Session cookie checks", "no explicitly selected session cookie observed", "Provide --session-cookie for a cookie known to be used for authentication.")
	}
	if matched > 1 {
		add("HJX-010", "review", "info", "Multiple selected Set-Cookie headers", "multiple cookies share selected name", "Review cookie scope and replacement behavior.")
	}
	add("HJX-LIFECYCLE", "skipped", "info", "Session lifecycle", "single response cannot establish session rotation or invalidation", "")
	return r
}
