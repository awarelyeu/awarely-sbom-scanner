package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestReleaseSignature(t *testing.T) {
	dir := t.TempDir()
	key, sig := filepath.Join(dir, "public.pem"), filepath.Join(dir, "binding.sig")
	data := []byte("synthetic release")
	hash := sha256.Sum256(data)
	verify := releaseVerifier(context.Background(), key, sig)
	for i, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P256(), elliptic.P384()} {
		private, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0600); err != nil {
			t.Fatal(err)
		}
		if i != 1 {
			signed, err := ecdsa.SignASN1(rand.Reader, private, hash[:])
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(sig, signed, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if (verify(data) == nil) != (i == 0) || verify([]byte("other release")) == nil {
			t.Fatalf("signature case %d", i)
		}
	}
}
