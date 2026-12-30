package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"

	"github.com/awarelyeu/awarely-sbom-scanner/internal/safeio"
)

// Only an operator-supplied public key is trusted. The receipt cannot select a key or URL.
func releaseVerifier(ctx context.Context, keyFile, sigFile string) func([]byte) error {
	read := func(path string) ([]byte, error) {
		root, err := os.OpenRoot(filepath.Dir(path))
		if err != nil {
			return nil, err
		}
		defer root.Close()
		return safeio.ReadRegular(ctx, root, filepath.Base(path), 4096)
	}
	return func(payload []byte) error {
		invalid := errors.New("binding signature or trusted public key is invalid")
		key, err := read(keyFile)
		if err != nil {
			return invalid
		}
		block, rest := pem.Decode(key)
		if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 {
			return invalid
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		pub, ok := parsed.(*ecdsa.PublicKey)
		if err != nil || !ok || pub.Curve != elliptic.P256() {
			return invalid
		}
		sig, err := read(sigFile)
		digest := sha256.Sum256(payload)
		if err != nil || !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return invalid
		}
		return nil
	}
}
