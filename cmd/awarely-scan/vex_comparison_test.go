package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerifiedClaimsDoNotSuppressFindings(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	digest := sha256.Sum256(der)
	fp := hex.EncodeToString(digest[:])
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	policy := `{"version":1,"expiresAt":"` + future + `","issuers":[{"author":"QA","revoked":false,"spkiSha256":"` + fp + `","expiresAt":"` + future + `"}]}`
	trust := write("policy.json", []byte(policy))
	sbom := write("bom.json", []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"properties":[{"name":"awarely:coverage","value":"partial"}]},"components":[{"type":"library","name":"demo","version":"1.0.0","purl":"pkg:npm/demo@1.0.0","properties":[{"name":"awarely:evidence","value":"resolved-lockfile"}]}]}`))
	data := []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:qa","timestamp":"` + time.Now().UTC().Format(time.RFC3339) + `","version":1,"author":"QA","statements":[{"vulnerability":{"name":"EUVD-2026-7"},"products":[{"@id":"pkg:npm/demo@1.0.0"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`)
	report := `{"schemaVersion":1,"status":"complete","components":[{"ecosystem":"npm","name":"demo","version":"1.0.0","evidence":"resolved-lockfile"}],"coverage":{"componentsSubmitted":1,"from":"2026-01-01T00:00:00Z","to":"2026-12-01T00:00:00Z","catalogGeneratedAt":"2026-12-01T00:00:00Z","inventoryCoverage":"partial","unevaluated":[]},"matches":[{"cveId":"EUVD-2026-7","components":[{"componentIndex":0,"precision":"version"}]}],"summary":{"matchedCves":1,"componentMatches":1}}`
	args := []string{"vex", "--input", sbom, "--vex", write("vex.json", data), "--public-key", key, "--signature", write("vex.sig", ed25519.Sign(private, data)), "--trust-file", trust, "--report", write("report.json", []byte(report))}
	invoke := func(args []string, want int) reviewedVEX {
		var out, diag bytes.Buffer
		rc := run(context.Background(), args, &out, &diag)
		if rc != want {
			t.Fatalf("rc=%d want %d %s", rc, want, diag.String())
		}
		var v reviewedVEX
		if rc == 0 {
			if err := json.Unmarshal(out.Bytes(), &v); err != nil {
				t.Fatal(err)
			}
		} else if out.Len() != 0 {
			t.Fatal("data released after failed check")
		}
		return v
	}
	v := invoke(args, 0)
	if len(v.Comparison) != 1 || !v.Comparison[0].Conflict || v.Assessments[0].Status != "affected" || v.Statements[0].Status != "not_affected" {
		t.Fatal("missing conflict")
	}
	invoke(append(args, "--author", "QA", "--fingerprint", fp), 2)
	write("report.json", []byte(strings.Replace(report, "1.0.0", "1.0.1", 1)))
	invoke(args, 2)
	write("report.json", []byte(report))
	write("policy.json", []byte(strings.Replace(policy, "false", "true", 1)))
	invoke(args, 2)
}
