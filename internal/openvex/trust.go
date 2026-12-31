package openvex

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"regexp"
	"strings"
	"time"

	"github.com/awarelyeu/awarely-sbom-scanner/internal/inventory"
)

var fingerprint = regexp.MustCompile(`^[a-f0-9]{64}$`)

func expiry(s string) (time.Time, bool) {
	const layout = "2006-01-02T15:04:05Z"
	t, err := time.Parse(layout, s)
	return t, err == nil && t.Format(layout) == s
}

// TrustedIssuer reads policy from an independent, operator-selected file.
// Validate the whole file before returning, including any later revocation.
// The caller must still verify the signed bytes and author with VerifyVEX.
func TrustedIssuer(ctx context.Context, data, pub []byte, now time.Time) (string, string, error) {
	if len(data) > 65536 || len(pub) > 4096 || inventory.ValidateJSON(ctx, data) != nil {
		return "", "", errVEX
	}
	block, _ := pem.Decode(pub)
	if block == nil || block.Type != "PUBLIC KEY" {
		return "", "", errVEX
	}
	digest := sha256.Sum256(block.Bytes)
	pin := hex.EncodeToString(digest[:])
	var doc object
	if json.Unmarshal(data, &doc) != nil || len(doc) != 3 || doc["version"] != float64(1) {
		return "", "", errVEX
	}
	deadline, ok := expiry(stringField(doc, "expiresAt"))
	entries, valid := arrayField(doc, "issuers")
	if !ok || !now.Before(deadline) || !valid || len(entries) < 1 || len(entries) > 256 {
		return "", "", errVEX
	}
	seen := map[string]bool{}
	author := ""
	for _, item := range entries {
		row, _ := item.(object)
		name, h := stringField(row, "author"), stringField(row, "spkiSha256")
		until, dated := expiry(stringField(row, "expiresAt"))
		revoked, explicit := row["revoked"].(bool)
		if len(row) != 4 || strings.TrimSpace(name) != name || name == "" || !inventory.ValidText(name, 200) || !dated || !explicit || !fingerprint.MatchString(h) || seen[h] {
			return "", "", errVEX
		}
		seen[h] = true
		if pin == h && !revoked && now.Before(until) {
			author = name
		}
	}
	if author == "" {
		return "", "", errVEX
	}
	return pin, author, nil
}
