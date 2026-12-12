package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// ValidateJSON bounds recursive input and rejects duplicate object members,
// including equivalent escaped names. Unknown project fields are validated
// but never copied to the inventory.
func ValidateJSON(ctx context.Context, b []byte) error {
	return validateJSON(ctx, b, MaxManifestBytes, 150000, 16384)
}

// Use the larger budget only for selected SBOMs. Keep generic project input
// and HTTP response limits unchanged.
func ValidateSBOM(ctx context.Context, b []byte) error {
	return validateJSON(ctx, b, MaxOutputBytes, 2500000, 16384)
}

// ValidateCheck allows catalog descriptions up to 64,000 UTF-16 code units
// while keeping credential, manifest and collector text limits independent.
func ValidateCheck(ctx context.Context, b []byte) error {
	return validateJSON(ctx, b, MaxCheckBytes, 2500000, 256000)
}

func validateJSON(ctx context.Context, b []byte, maxBytes, maxNodes, maxString int) error {
	if len(b) > maxBytes || !utf8.Valid(b) {
		return errors.New("invalid or oversized JSON")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	nodes := 0
	var value func(int) error
	value = func(depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		nodes++
		if depth > 16 || nodes > maxNodes {
			return errors.New("JSON complexity limit exceeded")
		}
		t, err := d.Token()
		if err != nil {
			return errors.New("invalid JSON")
		}
		if s, ok := t.(string); ok && len(s) > maxString {
			return errors.New("JSON string limit exceeded")
		}
		if delim, ok := t.(json.Delim); ok {
			switch delim {
			case '{':
				seen := map[string]bool{}
				for d.More() {
					key, err := d.Token()
					if err != nil {
						return errors.New("invalid JSON object")
					}
					s, ok := key.(string)
					if !ok || len(s) > 1024 || seen[s] {
						return errors.New("duplicate or invalid JSON member")
					}
					seen[s] = true
					if err := value(depth + 1); err != nil {
						return err
					}
				}
				end, err := d.Token()
				if err != nil || end != json.Delim('}') {
					return errors.New("invalid JSON object")
				}
			case '[':
				for d.More() {
					if err := value(depth + 1); err != nil {
						return err
					}
				}
				end, err := d.Token()
				if err != nil || end != json.Delim(']') {
					return errors.New("invalid JSON array")
				}
			default:
				return errors.New("invalid JSON delimiter")
			}
		}
		return nil
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}
