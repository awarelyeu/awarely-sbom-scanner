package inventory

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalComponentEvidence(t *testing.T) {
	ctx := context.Background()
	archive := strings.Repeat("a", 128)
	cpe := "cpe:2.3:a:vendor:demo:1.0.0:*:*:*:*:*:*:*"
	url := "https://registry.npmjs.org/@vendor/demo/-/demo-1.0.0.tgz"
	raw := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
 {"type":"library","name":"@vendor/demo","version":"1.0.0","purl":"pkg:npm/%40vendor/demo@1.0.0","bom-ref":"lib",
 "manufacturer":{"name":"Maker Co.","contact":[{"email":"private@example.org"}]},"supplier":{"name":"Dist SRL","url":["https://private.invalid"]},"publisher":"Other",
 "cpe":"` + cpe + `","licenses":[{"expression":"MIT AND ISC"}],
 "externalReferences":[{"type":"distribution","url":"` + url + `","hashes":[{"alg":"SHA-512","content":"` + archive + `"}]},{"type":"distribution","url":"` + url + `?private=1"}]}]}`
	path := filepath.Join(t.TempDir(), "bom.json")
	run := func(data string, details bool) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		r, err := ImportWithDetails(ctx, path, details)
		if err != nil {
			t.Fatal(err)
		}
		out, err := Marshal(r, "demo", "test", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeCycloneDX(ctx, out); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "private") || strings.Contains(string(out), "Other") {
			t.Fatal("unrelated field copied")
		}
		return string(out)
	}
	plain, detail := run(raw, false), run(raw, true)
	for _, value := range []string{"Maker Co.", "Dist SRL", cpe, url, archive, "MIT AND ISC"} {
		if strings.Contains(plain, value) || !strings.Contains(detail, value) {
			t.Errorf("scope: %s", value)
		}
	}
	q, err := InspectWithPolicy(ctx, []byte(detail), "", "manufacturer,supplier,distributionHash,uri,cpe", 0, time.Now())
	if err != nil || q.Policy != "pass" || q.Evidence.Missing["hash"] != 1 {
		t.Fatal(q, err)
	}
	for _, field := range []string{"hash", "license"} {
		q, err = InspectWithPolicy(ctx, []byte(detail), "MIT,ISC", field, 0, time.Now())
		if err != nil || q.Policy != "fail" {
			t.Fatal(q, err)
		}
	}
	mismatch := run(strings.NewReplacer(cpe, strings.Replace(cpe, "1.0.0", "2.0.0", 1), url, url+"?private=1", "Maker Co.", "me@example.org", "Dist SRL", "NOASSERTION").Replace(raw), true)
	duplicate := run(strings.Replace(raw, `"components":[`, `"components":[{"type":"library","name":"@vendor/demo","version":"1.0.0","purl":"pkg:npm/%40vendor/demo@1.0.0"},`, 1), true)
	for _, key := range []string{`"manufacturer"`, `"supplier"`, `"cpe"`, `"externalReferences"`} {
		if strings.Contains(mismatch, key) || strings.Contains(duplicate, key) {
			t.Error("ambiguous evidence", key)
		}
	}
}

func TestArchiveEvidenceConflict(t *testing.T) {
	c, err := NewComponent("npm", "demo", "1.0.0", "resolved-lockfile", nil)
	if err != nil {
		t.Fatal(err)
	}
	addEvidence(&c, lockEntry{License: "(MIT AND Zlib)", Resolved: npmDistribution(&c), Integrity: "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= sha256-BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
	if c.Licenses[0].Expression != "MIT AND Zlib" || len(c.ExternalReferences[0].Hashes) != 0 {
		t.Fatal(c)
	}
	if len(distributionHashes([]Digest{{"SHA-512", "bad"}})) != 0 {
		t.Fatal("invalid digest")
	}
}
