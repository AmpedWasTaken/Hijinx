package capture

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/AmpedWasTaken/Hijinx/internal/audit"
)

const maxSize = 8 << 20

type Report struct {
	Schema     int        `json:"schema"`
	Origin     string     `json:"origin"`
	Entries    int        `json:"entries_total"`
	Excluded   int        `json:"entries_excluded"`
	Unusable   int        `json:"entries_unusable"`
	Responses  []Response `json:"responses"`
	Limitation string     `json:"limitation"`
}

type Response struct {
	Entry int          `json:"entry"`
	Audit audit.Report `json:"audit"`
}

type entry struct {
	Started string `json:"startedDateTime"`
	Request struct {
		URL string `json:"url"`
	} `json:"request"`
	Response struct {
		Status  int `json:"status"`
		Headers []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"headers"`
	} `json:"response"`
}

func Import(r io.Reader, origin string, selected int, opts audit.Options) (Report, error) {
	out := Report{Schema: 1, Responses: []Response{}, Limitation: "Capture may omit or redact headers; observations describe recorded responses only."}
	u, err := url.Parse(origin)
	if err != nil || !validURL(u) || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery {
		return out, errors.New("provide an HTTP(S) origin without a path or query")
	}
	if selected < 0 {
		return out, errors.New("entry must be a positive index or zero for all")
	}
	out.Origin = originOf(u)

	data, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err != nil || len(data) > maxSize {
		return out, errors.New("unreadable HAR or exceeds 8 MiB")
	}
	var file struct {
		Log struct {
			Entries []entry `json:"entries"`
		} `json:"log"`
	}
	if json.Unmarshal(data, &file) != nil || file.Log.Entries == nil {
		return out, errors.New("invalid HAR: expected log.entries")
	}
	out.Entries = len(file.Log.Entries)
	if selected > out.Entries {
		return out, errors.New("entry index outside capture")
	}

	for i, e := range file.Log.Entries {
		target, err := url.Parse(e.Request.URL)
		if (selected != 0 && selected != i+1) || err != nil || !validURL(target) || originOf(target) != out.Origin {
			out.Excluded++
			continue
		}
		captured, err := time.Parse(time.RFC3339Nano, e.Started)
		if err != nil || e.Response.Status < 100 || e.Response.Status > 599 || len(e.Response.Headers) == 0 {
			out.Unusable++
			continue
		}

		headers := make(http.Header)
		for _, h := range e.Response.Headers {
			switch strings.ToLower(h.Name) {
			case "set-cookie", "strict-transport-security", "cache-control", "referrer-policy", "content-type", "x-frame-options", "content-security-policy":
				headers.Add(h.Name, h.Value)
			}
		}
		if len(out.Responses) >= 200 {
			return out, errors.New("capture exceeds 200 selected responses; use --entry to narrow the import")
		}
		report := audit.AnalyzeAt(target, e.Response.Status, headers, opts, captured)
		out.Responses = append(out.Responses, Response{Entry: i + 1, Audit: report})
	}
	return out, nil
}

func validURL(u *url.URL) bool {
	return u != nil && u.Hostname() != "" && u.User == nil && u.Fragment == "" && (u.Scheme == "http" || u.Scheme == "https")
}

func originOf(u *url.URL) string {
	host := strings.ToLower(u.Host)
	if (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
		host = strings.TrimSuffix(host, ":"+u.Port())
	}
	return u.Scheme + "://" + host
}
