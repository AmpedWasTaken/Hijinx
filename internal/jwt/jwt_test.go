package jwt

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func compact(header, payload string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload))
}

func TestAnalyze(t *testing.T) {
	token := compact(`{"alg":"none"}`, `{"exp":100,"iss":"private-issuer","sub":"private-subject"}`) + "."
	r, err := Analyze([]byte(token), Options{Now: time.Unix(200, 0), Issuer: "private-issuer"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Signature != "not_verified" {
		t.Fatal("unsigned token must not be verified")
	}
	data, err := json.Marshal(r)
	if err != nil || strings.Contains(string(data), "private-") {
		t.Fatal("report contains private claim values")
	}
	for _, id := range []string{"HJX-026", "HJX-027"} {
		found := false
		for _, c := range r.Checks {
			if c.ID == id && c.Status == "observed" {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing check %s", id)
		}
	}
}

func TestDuplicateClaims(t *testing.T) {
	token := compact(`{"alg":"none"}`, `{"exp":100,"exp":200}`) + "."
	if _, err := Analyze([]byte(token), Options{}); err == nil {
		t.Fatal("duplicate claims accepted")
	}
}

func TestSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	input := compact(`{"alg":"RS256"}`, `{"exp":200}`)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{
		PublicKey: pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)}),
		Now:       time.Unix(100, 0),
	}
	r, err := Analyze([]byte(input+"."+base64.RawURLEncoding.EncodeToString(signature)), opts)
	if err != nil || r.Signature != "verified" {
		t.Fatalf("signature verification failed: %v", err)
	}
	signature[0] ^= 1
	r, err = Analyze([]byte(input+"."+base64.RawURLEncoding.EncodeToString(signature)), opts)
	if err != nil || r.Signature != "invalid" {
		t.Fatalf("modified signature accepted: %v", err)
	}
}
