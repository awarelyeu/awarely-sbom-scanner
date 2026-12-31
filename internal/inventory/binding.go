package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/awarelyeu/awarely-sbom-scanner/internal/safeio"
)

type releaseSubject struct {
	name, version, digest string
}

// Only the subject of the build can identify the release artifact. Dependency
// hashes, installed package lists and normalised imports are not substitutes.
func releaseRoot(meta object) releaseSubject {
	phases, _ := arrayField(meta, "lifecycles")
	if len(phases) != 1 {
		return releaseSubject{}
	}
	phase, _ := phases[0].(object)
	if stringField(phase, "phase") != "build" {
		return releaseSubject{}
	}
	root, _ := meta["component"].(object)
	hashes, _ := arrayField(root, "hashes")
	var digest string
	for _, v := range hashes {
		h, _ := v.(object)
		if stringField(h, "alg") == "SHA-256" {
			if digest != "" {
				return releaseSubject{}
			}
			digest = strings.ToLower(stringField(h, "content"))
		}
	}
	return releaseSubject{stringField(root, "name"), stringField(root, "version"), digest}
}

func bindingField(props []Property, name string) string {
	var value string
	seen := false
	for _, p := range props {
		if p.Name == name {
			if seen {
				return ""
			}
			seen = true
			value = p.Value
		}
	}
	return value
}

// ValidateRelease checks byte identity and the release context. An optional
// verifier authenticates the same binding bytes before they are interpreted.
func ValidateRelease(ctx context.Context, data []byte, artifact, binding string, authenticate func([]byte) error) error {
	doc, err := DecodeCycloneDX(ctx, data)
	if err != nil {
		return err
	}
	if err := doc.validateInventory(ctx); err != nil {
		return err
	}
	sub := doc.subject
	rev := bindingField(doc.Properties, "awarely:source-revision")
	target := bindingField(doc.Properties, "awarely:target")
	if doc.DeclaredType != "build" || sub.digest == "" || !nonblank(sub.name) || !nonblank(sub.version) || !nonblank(target) ||
		len(rev) != 40 || !hexDigest.MatchString(rev) || rev != strings.ToLower(rev) {
		return errors.New("expected Build SBOM with one root SHA-256, release, target and source revision")
	}
	for _, p := range doc.Properties {
		if p.Name == "awarely:sbom-type-origin" && bindingField(doc.Properties, p.Name) != "collection" {
			return errors.New("expected original build evidence")
		}
	}
	invalid := errors.New("invalid or inconsistent release binding")
	dir, err := os.OpenRoot(filepath.Dir(binding))
	if err != nil {
		return invalid
	}
	defer dir.Close()
	const limit = 16 * 1024
	raw, err := safeio.ReadRegular(ctx, dir, filepath.Base(binding), limit)
	if err != nil || validateJSON(ctx, raw, limit, 32, 1024) != nil {
		return invalid
	}
	if authenticate != nil {
		if err := authenticate(raw); err != nil {
			return err
		}
	}
	var b object
	sum := sha256.Sum256(data)
	if json.Unmarshal(raw, &b) != nil || len(b) != 7 || b["schemaVersion"] != float64(1) ||
		b["name"] != sub.name || b["release"] != sub.version || b["gitCommit"] != rev || b["target"] != target ||
		b["artifactSha256"] != sub.digest || b["sbomSha256"] != hex.EncodeToString(sum[:]) {
		return invalid
	}
	actual, err := safeio.SHA256Regular(ctx, artifact, 1<<30)
	if err != nil {
		return err
	}
	if actual != sub.digest {
		return errors.New("artifact SHA-256 does not match the Build SBOM")
	}
	return nil
}
