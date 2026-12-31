package openvex

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

const sampleGraph = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","bom-ref":"root","name":"demo"}},"components":[{"type":"library","bom-ref":"lib","purl":"pkg:npm/demo@1.2.3","name":"demo","version":"1.2.3","licenses":[{"license":{"id":"MIT"}}]}],"dependencies":[{"ref":"root","dependsOn":["lib"]}]}`

func TestPinnedVEX(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(der)
	pin := hex.EncodeToString(hash[:])
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	raw := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:qa","timestamp":"2026-12-09T00:00:00Z","version":1,"author":"QA","statements":[{"vulnerability":{"name":"EUVD-2026-7"},"products":[{"@id":"pkg:npm/demo@1.2.3"}],"status":"not_affected","impact_statement":"not loaded"}]}`
	check := func(msg, signed, pinned, author string, days int) *VerifiedVEX {
		t.Helper()
		out, err := VerifyVEX(context.Background(), []byte(sampleGraph), []byte(msg), ed25519.Sign(key, []byte(signed)), pemKey, pinned, author, days, now)
		if (out == nil) != (err != nil) {
			t.Fatal("unexpected response")
		}
		return out
	}
	v := check(raw, raw, pin, "QA", 90)
	if v == nil || len(v.Statements) != 1 || v.Statements[0].Status != "not_affected" {
		t.Fatal(v)
	}
	for _, tc := range []string{strings.Replace(raw, "not loaded", "", 1), strings.Replace(raw, "12-09", "01-01", 1), strings.Replace(raw, "12-09", "12-11", 1), strings.Replace(raw, `"author":"QA"`, `"author":"QA","author":"QA"`, 1)} {
		if !json.Valid([]byte(tc)) || check(tc, tc, pin, "QA", 90) != nil {
			t.Fatal("unexpected acceptance")
		}
	}
	if check(raw+" ", raw, pin, "QA", 90) != nil || check(raw, raw, pin, "Other", 90) != nil || check(raw, raw, "bad", "QA", 90) != nil {
		t.Fatal("wrong issuer or signature")
	}
	other := strings.Replace(raw, "1.2.3", "1.2.4", 1)
	if q := check(other, other, pin, "QA", 90); q == nil || q.Unmatched != 1 || len(q.Statements) != 0 {
		t.Fatal(q)
	}
}
