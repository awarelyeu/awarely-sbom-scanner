package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOfflineReleaseBinding(t *testing.T) {
	dir := t.TempDir()
	sbom, artifact, binding := filepath.Join(dir, "binary.cdx.json"), filepath.Join(dir, "app"), filepath.Join(dir, "binding.json")
	const body = "synthetic binary"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	revision := strings.Repeat("a", 40)
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[],"metadata":{"lifecycles":[{"phase":"build"}],"component":{"type":"application","name":"demo","version":"v1.0.0","hashes":[{"alg":"SHA-256","content":"` + digest + `"}]},"properties":[{"name":"awarely:target","value":"linux/amd64"},{"name":"awarely:source-revision","value":"` + revision + `"}]}}`
	receipt := func(text string) string {
		return fmt.Sprintf(`{"schemaVersion":1,"name":"demo","release":"v1.0.0","gitCommit":"%s","target":"linux/amd64","artifactSha256":"%s","sbomSha256":"%x"}`, revision, digest, sha256.Sum256([]byte(text)))
	}
	base := []string{"validate", "--input", sbom}
	pair := []string{"--artifact", artifact, "--binding", binding}
	write := func(path, s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want int, flags ...string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := run(context.Background(), append(base, flags...), &out, &errOut)
		if code != want || (code != 0 && out.Len() != 0) || (code == 0 && len(flags) > 0 && !strings.Contains(out.String(), "SHA-256")) {
			t.Fatalf("status %d: %s %s", code, out.String(), errOut.String())
		}
	}
	write(sbom, doc)
	write(artifact, body)
	write(binding, receipt(doc))
	check(0)
	check(0, pair...)
	check(2, pair[:2]...)
	check(2, pair[2:]...)
	check(2, "--artifact", "", "--binding", "")
	check(2, append(pair, "--artifact", artifact)...)
	write(artifact, body+"!")
	check(2, pair...)
	write(artifact, body)
	write(sbom, doc+"\n")
	check(2, pair...)
	write(sbom, doc)
	for _, change := range [][2]string{{"demo", "other"}, {"v1.0.0", "v1.0.1"}, {revision, strings.Repeat("b", 40)}, {"amd64", "arm64"}, {digest, strings.Repeat("f", 64)}, {`"schemaVersion":1`, `"schemaVersion":2`}, {`"name":"demo"`, `"name":"other","n\u0061me":"demo"`}, {`"name":"demo"`, `"extra":1,"name":"demo"`}} {
		write(binding, strings.Replace(receipt(doc), change[0], change[1], 1))
		check(2, pair...)
	}
	for _, change := range [][2]string{{digest, strings.Repeat("0", 64)}, {"SHA-256", "SHA3-256"}, {"build", "pre-build"}, {"build", "operations"}, {`"hashes":[`, `"hashes":[{"alg":"SHA-256","content":"` + digest + `"},`}, {`"properties":[`, `"properties":[{"name":"awarely:target","value":"linux/amd64"},`}} {
		other := strings.Replace(doc, change[0], change[1], 1)
		write(sbom, other)
		write(binding, receipt(other))
		check(2, pair...)
	}
	write(sbom, doc)
	write(binding, receipt(doc))
	link := filepath.Join(dir, "link")
	if err := os.Symlink(artifact, link); err != nil {
		t.Fatal(err)
	}
	check(2, "--artifact", link, "--binding", binding)
	check(0, pair...)
}
