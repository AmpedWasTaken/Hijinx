package audit

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func checkCookies(u *url.URL, headers http.Header, opts Options, now time.Time, add addFinding) int {
	lines := headers.Values("Set-Cookie")
	matched := 0
	for _, line := range lines {
		c, err := http.ParseSetCookie(line)
		if err != nil {
			add("HJX-012", "observed", "info", "Malformed Set-Cookie header", "cookie parser rejected header; value omitted", "Review cookie syntax.")
			continue
		}
		if opts.SessionCookie == "" || c.Name != opts.SessionCookie {
			continue
		}
		matched++
		evidence := fmt.Sprintf("selected session cookie #%d", matched)

		if c.MaxAge < 0 || (c.MaxAge == 0 && !c.Expires.IsZero() && !c.Expires.After(now)) {
			add("HJX-007", "review", "info", "Session cookie appears to be expiring", evidence, "")
			continue
		}
		check := func(id, title, remedy string, ok bool) {
			if ok {
				add(id, "passed", "info", title+" present", evidence, "")
			} else {
				add(id, "observed", "medium", title+" absent", evidence, remedy)
			}
		}
		check("HJX-001", "Secure attribute", "Set Secure on authentication cookies.", c.Secure)
		check("HJX-002", "HttpOnly attribute", "Set HttpOnly on authentication cookies unless script access is required.", c.HttpOnly)

		switch c.SameSite {
		case http.SameSiteLaxMode, http.SameSiteStrictMode:
			add("HJX-003", "passed", "info", "Explicit SameSite restriction", evidence, "")
		case http.SameSiteNoneMode:
			if !c.Secure {
				add("HJX-004", "observed", "medium", "SameSite=None without Secure", evidence, "Use Secure with SameSite=None.")
			} else {
				add("HJX-003", "review", "info", "Cross-site cookie use enabled", evidence, "Confirm that cross-site use is intended and CSRF defenses are appropriate.")
			}
		default:
			add("HJX-003", "review", "info", "SameSite not explicitly recognized", evidence, "Review SameSite requirements and browser defaults.")
		}

		if c.Domain != "" {
			add("HJX-005", "review", "info", "Session cookie has an explicit Domain", evidence, "Prefer a host-only cookie unless subdomain sharing is required.")
		}
		if c.Path == "/" {
			add("HJX-006", "review", "info", "Session cookie uses root path", evidence, "Review whether the cookie needs to be sent to every path; Path is not a security boundary.")
		}

		lifetime := c.Expires.Sub(now)
		if c.MaxAge > 0 {
			if c.MaxAge > 86400*30 {
				lifetime = 31 * 24 * time.Hour
			} else {
				lifetime = time.Duration(c.MaxAge) * time.Second
			}
		}
		if lifetime > 30*24*time.Hour {
			add("HJX-007", "review", "info", "Session cookie lifetime exceeds 30 days", evidence, "Review intended persistence and server-side expiry. Cookie lifetime does not establish session lifetime.")
		}

		if strings.HasPrefix(c.Name, "__Host-") && (!c.Secure || c.Path != "/" || c.Domain != "" || u.Scheme != "https") {
			add("HJX-008", "observed", "info", "Invalid __Host- cookie configuration", evidence, "Use HTTPS, Secure, Path=/ and no Domain attribute.")
		}
		if strings.HasPrefix(c.Name, "__Secure-") && (!c.Secure || u.Scheme != "https") {
			add("HJX-009", "observed", "info", "Invalid __Secure- cookie configuration", evidence, "Use HTTPS and Secure on __Secure- cookies.")
		}
	}
	if matched == 0 {
		add("HJX-COOKIE", "skipped", "info", "Session cookie checks", "no explicitly selected session cookie observed", "Provide --session-cookie for a cookie known to be used for authentication.")
	}
	if matched > 1 {
		add("HJX-010", "review", "info", "Multiple selected Set-Cookie headers", "multiple cookies share selected name", "Review cookie scope and replacement behavior.")
	}
	return len(lines)
}
