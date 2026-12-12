package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/inventory"
	"io"
)

// Small uploads stay byte-compatible with v1. The server verifies all blocks
// and validates the original snapshot before making any source visible.
func syncBody(s Snapshot) ([]byte, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	if len(raw) <= 2<<20 && len(s.Components) <= 5000 {
		return raw, nil
	}
	if len(raw) > 24<<20 || len(s.Components) > inventory.MaxComponents {
		return nil, errors.New("source exceeds the normalized inventory budget")
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err = writer.Write(raw); err != nil {
		return nil, err
	}
	if err = writer.Close(); err != nil {
		return nil, err
	}
	parts := make([]string, 0, 8)
	for compressed.Len() > 0 {
		parts = append(parts, base64.StdEncoding.EncodeToString(compressed.Next(18<<10)))
	}
	sum := sha256.Sum256(raw)
	result, err := json.Marshal(struct {
		Schema int      `json:"schemaVersion"`
		Format string   `json:"format"`
		Parts  []string `json:"parts"`
		Digest string   `json:"sha256"`
		Bytes  int      `json:"expandedBytes"`
		Count  int      `json:"componentCount"`
	}{2, "gzip-json-v1", parts, hex.EncodeToString(sum[:]), len(raw), len(s.Components)})
	if err != nil {
		return nil, err
	}
	if len(result) > 2<<20 {
		return nil, errors.New("packed source exceeds the API byte budget")
	}
	return result, nil
}

// The normal check receipt validator still runs on the decoded JSON.
func unpackResult(ctx context.Context, data []byte) ([]byte, error) {
	var envelope struct {
		Schema int      `json:"schemaVersion"`
		Format string   `json:"format"`
		Parts  []string `json:"parts"`
		Digest string   `json:"sha256"`
		Bytes  int      `json:"expandedBytes"`
	}
	invalid := errors.New("invalid or incomplete packed check result")
	if json.Unmarshal(data, &envelope) != nil {
		return nil, invalid
	}
	if envelope.Schema == 1 {
		return data, nil
	}
	if envelope.Schema != 2 || envelope.Format != "gzip-json-v1" || len(envelope.Parts) == 0 || len(envelope.Parts) > 427 || envelope.Bytes < 1 || envelope.Bytes > inventory.MaxCheckBytes {
		return nil, invalid
	}
	var packed bytes.Buffer
	for i, s := range envelope.Parts {
		if len(s) == 0 || len(s) > 12288 || i+1 < len(envelope.Parts) && len(s) != 12288 {
			return nil, invalid
		}
		block, err := base64.StdEncoding.Strict().DecodeString(s)
		if err != nil || base64.StdEncoding.EncodeToString(block) != s {
			return nil, invalid
		}
		packed.Write(block)
	}
	reader, err := gzip.NewReader(&packed)
	if err != nil {
		return nil, invalid
	}
	reader.Multistream(false)
	raw, err := io.ReadAll(io.LimitReader(reader, int64(envelope.Bytes)+1))
	closeErr := reader.Close()
	if err != nil || closeErr != nil || packed.Len() != 0 || len(raw) != envelope.Bytes {
		return nil, invalid
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != envelope.Digest || inventory.ValidateCheck(ctx, raw) != nil {
		return nil, invalid
	}
	return raw, nil
}
