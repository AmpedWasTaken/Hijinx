package capture

import (
	"bytes"
	"errors"
	"io"

	"github.com/AmpedWasTaken/Hijinx/internal/audit"
)

type Comparison struct {
	Schema     int      `json:"schema"`
	Origin     string   `json:"origin"`
	Before     Snapshot `json:"before"`
	After      Snapshot `json:"after"`
	Changes    []Change `json:"changes"`
	Limitation string   `json:"limitation"`
}

type Snapshot struct {
	Entry  int    `json:"entry"`
	HTTP   int    `json:"http_status"`
	Cookie string `json:"selected_cookie"`
}

type Change struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Before string `json:"before"`
	After  string `json:"after"`
}

var comparable = []struct {
	id    string
	title string
}{
	{"HJX-001", "Secure attribute"},
	{"HJX-002", "HttpOnly attribute"},
	{"HJX-003", "SameSite policy"},
	{"HJX-004", "SameSite=None without Secure"},
	{"HJX-005", "Explicit Domain"},
	{"HJX-006", "Root Path"},
	{"HJX-007", "Cookie expiration and persistence"},
	{"HJX-008", "__Host- prefix"},
	{"HJX-009", "__Secure- prefix"},
	{"HJX-038", "HSTS policy"},
	{"HJX-039", "Cache policy"},
	{"HJX-041", "Referrer policy"},
	{"HJX-042", "Framing policy"},
}

func Compare(input io.Reader, origin string, before, after int, opts audit.Options) (Comparison, error) {
	out := Comparison{
		Schema:     1,
		Changes:    []Change{},
		Limitation: "Only recorded response metadata is compared. Missing Set-Cookie is not proof of logout; cookie expiration does not prove server-side invalidation or session rotation.",
	}
	if before < 1 || after <= before {
		return out, errors.New("select positive entry indices with --after greater than --before")
	}
	if opts.SessionCookie == "" {
		return out, errors.New("provide --session-cookie for the known authentication cookie")
	}

	data, err := io.ReadAll(io.LimitReader(input, maxSize+1))
	if err != nil || len(data) > maxSize {
		return out, errors.New("unreadable HAR or exceeds 8 MiB")
	}

	read := func(index int) (audit.Report, error) {
		report, err := Import(bytes.NewReader(data), origin, index, opts)
		if err != nil {
			return audit.Report{}, err
		}
		if len(report.Responses) != 1 {
			return audit.Report{}, errors.New("selected entry is outside origin or lacks usable response metadata")
		}
		out.Origin = report.Origin
		return report.Responses[0].Audit, nil
	}

	a, err := read(before)
	if err != nil {
		return out, err
	}
	b, err := read(after)
	if err != nil {
		return out, err
	}
	out.Before = Snapshot{Entry: before, HTTP: a.HTTP, Cookie: cookieState(a)}
	out.After = Snapshot{Entry: after, HTTP: b.HTTP, Cookie: cookieState(b)}

	if out.Before.Cookie != out.After.Cookie {
		out.Changes = append(out.Changes, Change{"HJX-SESSION", "Recorded cookie issuance", out.Before.Cookie, out.After.Cookie})
	}
	for _, rule := range comparable {
		left, right := findingState(a, rule.id), findingState(b, rule.id)
		if left != right {
			out.Changes = append(out.Changes, Change{rule.id, rule.title, left, right})
		}
	}
	return out, nil
}

func cookieState(r audit.Report) string {
	for _, f := range r.Findings {
		if f.ID == "HJX-010" || f.ID == "HJX-012" {
			return "ambiguous"
		}
	}
	for _, f := range r.Findings {
		switch {
		case f.ID == "HJX-COOKIE" && f.Status == "skipped":
			return "not_observed"
		case f.ID == "HJX-007" && f.Title == "Session cookie appears to be expiring":
			return "expiration_observed"
		case f.ID == "HJX-001":
			return "issuance_observed"
		}
	}
	return "unknown"
}

func findingState(r audit.Report, id string) string {
	state := ""
	for _, f := range r.Findings {
		if f.ID != id {
			continue
		}
		if state != "" {
			return "multiple"
		}
		state = f.Status
	}
	if state == "" {
		return "not_observed"
	}
	return state
}
