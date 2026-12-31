package openvex

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/inventory"
	"regexp"
	"strings"
	"time"
)

type object = map[string]any

func stringField(row object, field string) string       { s, _ := row[field].(string); return s }
func arrayField(row object, field string) ([]any, bool) { v, ok := row[field].([]any); return v, ok }

// A statement is a publisher assertion for one advisory and one exact package.
// It never overrides check results, coverage gaps, or CI severity decisions.
type Statement struct {
	ID      string `json:"id"`
	Product string `json:"product"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	Date    string `json:"date"`
}
type VerifiedVEX struct {
	Author      string      `json:"author"`
	Fingerprint string      `json:"spkiSha256"`
	Digest      string      `json:"documentSha256"`
	Unmatched   int         `json:"unmatched"`
	Statements  []Statement `json:"statements"`
}

var advisoryID = regexp.MustCompile("^(CVE-[0-9]{4}-[0-9]{4,}|EUVD-[0-9]{4}-[0-9]+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$")
var errVEX = errors.New("invalid, ambiguous, expired or untrusted OpenVEX statement")

func fresh(date string, now time.Time, days int) bool {
	t, err := time.Parse(time.RFC3339Nano, date)
	return err == nil && !t.After(now.Add(5*time.Minute)) && now.Sub(t) <= time.Duration(days)*24*time.Hour
}
func VerifyVEX(ctx context.Context, sbom, raw, sig, pub []byte, pin, author string, days int, now time.Time) (*VerifiedVEX, error) {
	if len(sig) != ed25519.SignatureSize || len(pub) > 4096 || len(raw) > inventory.MaxManifestBytes || days < 1 || days > 3650 || !inventory.ValidText(author, 200) || strings.TrimSpace(author) != author || author == "" {
		return nil, errVEX
	}
	block, tail := pem.Decode(pub)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(tail)) != 0 || !bytes.HasPrefix(bytes.TrimSpace(pub), []byte("-----BEGIN PUBLIC KEY-----")) {
		return nil, errVEX
	}
	hash := sha256.Sum256(block.Bytes)
	if hex.EncodeToString(hash[:]) != pin {
		return nil, errVEX
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	ed, ok := key.(ed25519.PublicKey)
	if err != nil || !ok || !ed25519.Verify(ed, raw, sig) {
		return nil, errVEX
	}
	if err = inventory.ValidateJSON(ctx, raw); err != nil {
		return nil, err
	}
	var doc object
	if json.Unmarshal(raw, &doc) != nil || doc["@context"] != "https://openvex.dev/ns/v0.2.0" || doc["author"] != author || strings.TrimSpace(stringField(doc, "@id")) == "" {
		return nil, errVEX
	}
	ver, _ := doc["version"].(float64)
	date := stringField(doc, "timestamp")
	rows, _ := arrayField(doc, "statements")
	if ver < 1 || ver > 9007199254740991 || ver != float64(int64(ver)) || !fresh(date, now, days) || len(rows) == 0 {
		return nil, errVEX
	}
	bom, err := inventory.DecodeCycloneDX(ctx, sbom)
	if err != nil {
		return nil, err
	}
	products := map[string]bool{}
	for _, c := range bom.Components {
		if c.Type != "file" && inventory.HasVersionedURL(c.Component) {
			products[c.PURL] = true
		}
	}
	digest := sha256.Sum256(raw)
	result := &VerifiedVEX{Author: author, Fingerprint: pin, Digest: hex.EncodeToString(digest[:]), Statements: []Statement{}}
	seen := map[[2]string]bool{}
	for _, item := range rows {
		s, _ := item.(object)
		v, _ := s["vulnerability"].(object)
		id := stringField(v, "name")
		if _, ok := v["name"]; !ok {
			id = stringField(v, "@id")
		}
		issued := date
		if _, ok := s["timestamp"]; ok {
			issued = stringField(s, "timestamp")
		}
		entries, _ := arrayField(s, "products")
		if !advisoryID.MatchString(id) || len(entries) == 0 || !fresh(issued, now, days) {
			return nil, errVEX
		}
		status := stringField(s, "status")
		reason := strings.TrimSpace(stringField(s, "action_statement"))
		switch status {
		case "not_affected":
			reason = stringField(s, "justification")
			switch reason {
			case "component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist":
			default:
				reason = strings.TrimSpace(stringField(s, "impact_statement"))
			}
			if reason == "" {
				return nil, errVEX
			}
		case "affected":
			if reason == "" {
				return nil, errVEX
			}
		case "under_investigation":
			status = "unknown"
		case "fixed":
		default:
			return nil, errVEX
		}
		for _, item := range entries {
			p, _ := item.(object)
			product := stringField(p, "@id")
			if _, scoped := p["subcomponents"]; scoped || !products[product] {
				result.Unmatched++
				continue
			}
			k := [2]string{id, product}
			if seen[k] {
				return nil, errVEX
			}
			seen[k] = true
			result.Statements = append(result.Statements, Statement{id, product, status, reason, issued})
		}
	}
	return result, nil
}
