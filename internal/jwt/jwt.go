package jwt

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"strings"
	"time"
)

const MaxSize = 64 << 10

type Check struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type Report struct {
	Schema    int     `json:"schema"`
	Signature string  `json:"signature"`
	Checks    []Check `json:"checks"`
}

type Options struct {
	Issuer    string
	Audience  string
	PublicKey []byte
	Now       time.Time
}

func Analyze(input []byte, opts Options) (Report, error) {
	r := Report{Schema: 1, Signature: "not_verified", Checks: []Check{}}
	add := func(id, status, detail string) {
		r.Checks = append(r.Checks, Check{id, status, detail})
	}
	if len(input) > MaxSize || len(opts.PublicKey) > MaxSize {
		return r, errors.New("input exceeds 64 KiB")
	}
	parts := strings.Split(string(bytes.TrimSpace(input)), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return r, errors.New("expected compact JWT with three segments")
	}
	decode := base64.RawURLEncoding.Strict().DecodeString
	header, err := decode(parts[0])
	if err != nil {
		return r, errors.New("invalid JWT header encoding")
	}
	payload, err := decode(parts[1])
	if err != nil {
		return r, errors.New("invalid JWT payload encoding")
	}
	sig, err := decode(parts[2])
	if err != nil {
		return r, errors.New("invalid JWT signature encoding")
	}
	h, err := object(header)
	if err != nil {
		return r, errors.New("invalid or duplicate JWT header fields")
	}
	p, err := object(payload)
	if err != nil {
		return r, errors.New("invalid or duplicate JWT claims")
	}
	add("HJX-024", "passed", "Compact JWT structure parsed")
	var alg string
	if json.Unmarshal(h["alg"], &alg) != nil || alg == "" {
		return r, errors.New("missing or invalid signing algorithm")
	}
	if alg == "none" || len(sig) == 0 {
		add("HJX-026", "observed", "Unsigned token or missing signature")
	} else {
		add("HJX-025", "review", "Signing algorithm declared; application policy not established")
	}
	for _, name := range []string{"jku", "x5u", "jwk", "x5c"} {
		if _, ok := h[name]; ok {
			add("HJX-034", "review", "Token contains a key reference or embedded key; not trusted or fetched")
			break
		}
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	exp, hasExp, expErr := numericDate(p, "exp")
	iat, hasIat, iatErr := numericDate(p, "iat")
	nbf, hasNbf, nbfErr := numericDate(p, "nbf")
	switch {
	case expErr:
		add("HJX-027", "observed", "Expiration claim is not a supported numeric date")
	case !hasExp:
		add("HJX-028", "review", "Expiration claim absent")
	case exp <= now.Unix():
		add("HJX-027", "observed", "Token expiration is in the past")
	default:
		add("HJX-027", "passed", "Token expiration is in the future")
	}
	switch {
	case nbfErr:
		add("HJX-030", "observed", "Not-before claim is not a supported numeric date")
	case hasNbf && nbf > now.Unix():
		add("HJX-030", "observed", "Token is not yet valid")
	case hasNbf:
		add("HJX-030", "passed", "Not-before date has passed")
	}
	switch {
	case iatErr:
		add("HJX-029", "review", "Issued-at claim is not a supported numeric date")
	case hasIat && iat > now.Unix():
		add("HJX-029", "review", "Issued-at date is in the future")
	case hasIat && hasExp && !expErr && exp < iat:
		add("HJX-029", "observed", "Expiration precedes issued-at")
	case hasIat && hasExp && !expErr && exp-iat > 86400:
		add("HJX-029", "review", "Declared token lifetime exceeds 24 hours")
	}
	checkExpected(p, "iss", opts.Issuer, "HJX-031", add)
	checkExpected(p, "aud", opts.Audience, "HJX-032", add)

	if len(opts.PublicKey) == 0 {
		add("HJX-035", "skipped", "No trusted public key supplied")
	} else if alg != "RS256" {
		add("HJX-035", "skipped", "Only RS256 public-key verification is supported")
	} else if _, ok := h["crit"]; ok {
		add("HJX-035", "skipped", "Critical header extensions are unsupported")
	} else if _, ok := h["b64"]; ok {
		add("HJX-035", "skipped", "Explicit b64 extension is unsupported")
	} else {
		key, err := publicKey(opts.PublicKey)
		if err != nil {
			return r, err
		}
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) != nil {
			r.Signature = "invalid"
			add("HJX-035", "observed", "Signature does not match supplied public key")
		} else {
			r.Signature = "verified"
			add("HJX-035", "passed", "RS256 signature matches supplied public key")
		}
	}
	return r, nil
}

func object(data []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return nil, errors.New("expected object")
	}
	m := make(map[string]json.RawMessage)
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		name, ok := t.(string)
		if !ok {
			return nil, errors.New("invalid key")
		}
		if _, exists := m[name]; exists {
			return nil, errors.New("duplicate key")
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, err
		}
		m[name] = value
	}
	t, err = d.Token()
	if err != nil || t != json.Delim('}') {
		return nil, errors.New("invalid object")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return m, nil
}

func numericDate(m map[string]json.RawMessage, name string) (int64, bool, bool) {
	raw, ok := m[name]
	if !ok {
		return 0, false, false
	}
	var n int64
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &n) != nil || n < 0 || n > 253402300799 {
		return 0, true, true
	}
	return n, true, false
}

func checkExpected(m map[string]json.RawMessage, name, expected, id string, add func(string, string, string)) {
	if expected == "" {
		add(id, "skipped", "No expected "+name+" supplied")
		return
	}
	var single string
	if json.Unmarshal(m[name], &single) == nil && single == expected {
		add(id, "passed", "Expected "+name+" matched")
		return
	}
	if name == "aud" {
		var values []string
		if json.Unmarshal(m[name], &values) == nil {
			for _, value := range values {
				if value == expected {
					add(id, "passed", "Expected "+name+" matched")
					return
				}
			}
		}
	}
	add(id, "observed", "Expected "+name+" did not match")
}

func publicKey(data []byte) (*rsa.PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one PEM RSA public key")
	}
	var key *rsa.PublicKey
	switch block.Type {
	case "PUBLIC KEY":
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err == nil {
			key, _ = parsed.(*rsa.PublicKey)
		}
	case "RSA PUBLIC KEY":
		key, _ = x509.ParsePKCS1PublicKey(block.Bytes)
	}
	if key == nil || key.N.BitLen() < 2048 || key.N.BitLen() > 8192 {
		return nil, errors.New("expected RSA public key of 2048 to 8192 bits")
	}
	return key, nil
}
