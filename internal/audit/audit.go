package audit

import (
	"context"
	"errors"
	"net/http"
	"net/url"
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

type addFinding func(id, state, severity, title, evidence, remedy string)

func Analyze(u *url.URL, status int, headers http.Header, opts Options) Report {
	return AnalyzeAt(u, status, headers, opts, time.Now())
}

func AnalyzeAt(u *url.URL, status int, headers http.Header, opts Options, captured time.Time) Report {
	r := Report{Schema: 1, Origin: u.Scheme + "://" + u.Host, HTTP: status, Findings: []Finding{}}
	add := func(id, state, severity, title, evidence, remedy string) {
		r.Findings = append(r.Findings, Finding{id, state, severity, title, evidence, remedy})
	}

	checkHeaders(u, headers, opts, add)
	r.Cookies = checkCookies(u, headers, opts, captured, add)
	add("HJX-LIFECYCLE", "skipped", "info", "Session lifecycle", "single response cannot establish session rotation or invalidation", "")
	return r
}
