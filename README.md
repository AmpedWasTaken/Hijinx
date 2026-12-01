<p align="center">
  <img src="assets/header.svg" alt="Hijinx" width="100%">
</p>

<p align="center">
  <a href="https://github.com/AmpedWasTaken/Hijinx/actions/workflows/ci.yml"><img src="https://github.com/AmpedWasTaken/Hijinx/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

Hijinx is a lightweight HTTP session security auditor written in Go. It checks cookie attributes and authentication-related response headers, and analyzes JWTs offline.

The first public version focuses on passive auditing and offline evidence analysis.

## Install

Download platform binaries from [GitHub Releases](https://github.com/AmpedWasTaken/Hijinx/releases) for Windows, Linux and macOS (amd64 and arm64). Verify downloads against `SHA256SUMS`.

For Go 1.23 or newer:

~~~sh
go install github.com/AmpedWasTaken/Hijinx/cmd/hijinx@latest
~~~

Or clone the repository and build:

~~~sh
go build -o hijinx ./cmd/hijinx
~~~

## Usage

Inspect a response on an authorized target:

~~~sh
hijinx audit --url https://staging.example.test --authorized --session-cookie session --sensitive
~~~

Analyze a JWT locally:

~~~sh
hijinx jwt --file token.txt
hijinx jwt --file token.txt --public-key public.pem --issuer example --audience app --json
~~~

Import a recorded HAR without network access:

~~~sh
hijinx import --file session.har --origin https://staging.example.test --session-cookie session --json
~~~

Use `--entry` to select one capture entry. HAR input is capped at 8 MiB and 200 analyzed responses; cookies are evaluated at the recorded capture time. Captures may omit or redact headers, so findings describe only recorded data.

Compare two recorded responses in the same HAR:

~~~sh
hijinx compare --file session.har --origin https://staging.example.test --before 1 --after 4 --session-cookie session
~~~

Comparison reports changes in cookie issuance, expiration indicators and recorded security policies. Entry indices refer to the original capture order; select entries from the same test session. No cookie values are compared or emitted.

All commands support JSON output and `--no-color`. Use `--help` for available options.

For HTTP audits and HAR imports, use `--verbose` for evidence and remediation, `--min-severity medium` to filter terminal rows, or `--fail-on medium` for CI. JSON always includes every check. Filters never affect the failure threshold or summary totals.

Export HTTP or HAR findings directly to a report:

~~~sh
hijinx audit --url https://staging.example.test --authorized --session-cookie session --format markdown > report.md
hijinx import --file session.har --origin https://staging.example.test --session-cookie session --format sarif > report.sarif
~~~

Markdown includes all checks. SARIF 2.1.0 includes observed findings of low severity or higher, with origin-level metadata rather than source-code locations. GitHub code scanning upload compatibility has not been validated.

Exit codes: 0 completed, 1 observed finding met the requested threshold, 2 input or execution error, 3 no usable HAR responses.

## Example output

Illustrative audit of a fictional response with a selected session cookie missing HttpOnly:

~~~text
  ][  HIJINX
  HTTP Session Security Auditor

  Origin   https://staging.example.test
  Version  0.1.0
  HTTP     200
  Cookies  1

  HJX-038       PASSED   info     Positive HSTS max-age observed
  HJX-039       PASSED   info     Explicit no-store directive present
  HJX-042       SKIPPED  info     Framing policy
  HJX-001       PASSED   info     Secure attribute present
  HJX-002       OBSERVED medium   HttpOnly attribute absent
  HJX-003       PASSED   info     Explicit SameSite restriction
  HJX-LIFECYCLE SKIPPED  info     Session lifecycle

  Summary  1 observed | 0 review | 4 passed | 2 skipped | 0 other

  One response inspected. No server-side session behavior verified.
~~~

## Checks

| Area | Current coverage |
| --- | --- |
| Cookies | Secure, HttpOnly, SameSite, domain, path, persistence, prefixes and syntax |
| Headers | HSTS, cache policy, referrer policy and framing indicators |
| JWT | Structure, duplicate fields, time claims, issuer, audience and key references |
| Signature | RS256 verification with a supplied trusted RSA public key |
| Capture | Offline HAR import, exact-origin filtering and per-response audit |
| Comparison | Recorded cookie issuance, expiration and security policy changes |

## Scope

The HTTP audit sends one GET request without credentials or redirects. Select a known authentication cookie to evaluate its attributes; ordinary cookies are not automatically treated as session credentials.

JWT analysis never contacts a server or fetches keys. A verified signature does not establish server acceptance or authorization. Numeric date checks currently support whole-second values; the 24-hour token and 30-day cookie thresholds are informational review criteria.

Reports omit token values, cookie values and URL paths and queries. A single response cannot prove session rotation, logout invalidation or other lifecycle behavior. Metadata comparisons do not verify server-side session behavior.

Only use Hijinx on systems and evidence you have permission to assess.

## License

[MIT](LICENSE)
