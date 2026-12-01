package audit

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func checkHeaders(u *url.URL, headers http.Header, opts Options, add addFinding) {
	if u.Scheme == "http" {
		add("HJX-037", "observed", "info", "Response retrieved over HTTP", "scheme=http", "Use HTTPS for authentication and sensitive responses.")
	} else {
		values := headers.Values("Strict-Transport-Security")
		switch {
		case len(values) == 0:
			add("HJX-038", "observed", "low", "HSTS header absent", "Strict-Transport-Security absent", "Consider HSTS on HTTPS responses after evaluating deployment requirements.")
		case len(values) != 1 || !positiveMaxAge(values[0]):
			add("HJX-038", "review", "info", "HSTS policy is disabled or not recognized", "no unambiguous positive max-age", "Review HSTS syntax and intended policy.")
		default:
			add("HJX-038", "passed", "info", "Positive HSTS max-age observed", "Strict-Transport-Security contains positive max-age", "")
		}
	}

	if opts.Sensitive {
		directives := cacheDirectives(headers.Values("Cache-Control"))
		switch {
		case directives["no-store"] && !directives["public"]:
			add("HJX-039", "passed", "info", "Explicit no-store directive present", "Cache-Control: no-store", "")
		case directives["public"]:
			add("HJX-039", "review", "info", "Sensitive response declares public caching", "operator marked response sensitive; public directive present", "Review shared-cache behavior and use no-store where appropriate.")
		default:
			add("HJX-039", "review", "info", "Sensitive response has no explicit no-store directive", "operator marked response sensitive", "Review caching requirements for this response.")
		}
	} else {
		add("HJX-039", "skipped", "info", "Sensitive response cache policy", "response not marked sensitive", "")
	}

	if headers.Get("Referrer-Policy") == "" {
		add("HJX-041", "review", "info", "No explicit Referrer-Policy", "header absent; browser defaults may apply", "Review referrer behavior for sensitive pages.")
	}
	if opts.Sensitive && strings.HasPrefix(strings.ToLower(headers.Get("Content-Type")), "text/html") {
		if headers.Get("X-Frame-Options") == "" && headers.Get("Content-Security-Policy") == "" {
			add("HJX-042", "review", "info", "No explicit framing policy observed", "X-Frame-Options and Content-Security-Policy absent", "Review framing requirements for sensitive pages.")
		} else {
			add("HJX-042", "review", "info", "Framing policy requires review", "one or more policy headers present", "Confirm effective frame-ancestors or X-Frame-Options policy.")
		}
	} else {
		add("HJX-042", "skipped", "info", "Framing policy", "response not identified as sensitive HTML", "")
	}
}

func positiveMaxAge(value string) bool {
	found := false
	for _, part := range strings.Split(value, ";") {
		name, raw, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !strings.EqualFold(strings.TrimSpace(name), "max-age") {
			continue
		}
		if found || !ok {
			return false
		}
		raw = strings.TrimSpace(raw)
		if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
			raw = raw[1 : len(raw)-1]
		}
		if raw == "" || strings.ContainsFunc(raw, func(r rune) bool { return r < '0' || r > '9' }) {
			return false
		}
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || n == 0 {
			return false
		}
		found = true
	}
	return found
}

func cacheDirectives(values []string) map[string]bool {
	result := make(map[string]bool)
	for _, value := range values {
		start := 0
		quoted, escaped := false, false
		for i, r := range value {
			if escaped {
				escaped = false
				continue
			}
			if quoted && r == '\\' {
				escaped = true
				continue
			}
			if r == '"' {
				quoted = !quoted
			}
			if r == ',' && !quoted {
				result[strings.ToLower(strings.TrimSpace(value[start:i]))] = true
				start = i + 1
			}
		}
		if !quoted {
			result[strings.ToLower(strings.TrimSpace(value[start:]))] = true
		}
	}
	return result
}
