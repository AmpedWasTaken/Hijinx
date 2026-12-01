# Hijinx

A small HTTP session security auditor written in Go.

Currently in development. Inspects a single HTTP response for cookie attributes and authentication-related headers.

## Build

Go 1.23 or newer.

~~~sh
go build -o hijinx ./cmd/hijinx
~~~

## Usage

~~~sh
hijinx audit --url https://staging.example.test --authorized
hijinx audit --url https://staging.example.test --authorized --session-cookie session --sensitive --json
~~~

Only inspect systems you have permission to test. Hijinx sends one GET request, does not follow redirects, and does not send credentials or save response bodies. Cookie checks require the operator to identify the session cookie; other cookies are not treated as authentication cookies.

Checks cover Secure, HttpOnly, SameSite, cookie prefixes, domain and path scope, persistence, HSTS, cache policy, referrer policy and framing indicators. Cookie lifetimes and scope observations are review items, not proof of a vulnerability.

Reports omit cookie values and URL paths and queries. A single response cannot prove server-side session rotation, logout invalidation or other lifecycle behavior. JWT and offline imports are not yet implemented.

