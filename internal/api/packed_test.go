package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/inventory"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestFleetPacking(t *testing.T) {
	s := Snapshot{SchemaVersion: 1, CollectorVersion: "qa", Coverage: "complete"}
	for i := 0; i <= 50000; i++ {
		s.Components = append(s.Components, Component{Ecosystem: "npm", Name: fmt.Sprintf("library-%05d", i), Version: "1.2.3", Evidence: "resolved-lockfile"})
		if len(s.Components) == 5000 {
			b, e := syncBody(s)
			plain, _ := json.Marshal(s)
			if e != nil || !bytes.Equal(b, plain) {
				t.Fatal("v1 changed")
			}
		}
		if len(s.Components) != 50000 {
			continue
		}
		b, e := syncBody(s)
		if e != nil || len(b) > 2<<20 {
			t.Fatal("valid large upload rejected", e)
		}
		var envelope struct {
			Parts                         []string
			SHA256                        string
			ComponentCount, ExpandedBytes int
		}
		if json.Unmarshal(b, &envelope) != nil || envelope.ComponentCount != 50000 || len(envelope.Parts) < 2 {
			t.Fatal("invalid header")
		}
		var buf bytes.Buffer
		for i, p := range envelope.Parts {
			block, e := base64.StdEncoding.Strict().DecodeString(p)
			if e != nil || len(p) > 24576 || i+1 < len(envelope.Parts) && len(p) != 24576 {
				t.Fatal("invalid block")
			}
			buf.Write(block)
		}
		reader, e := gzip.NewReader(&buf)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := io.ReadAll(reader)
		reader.Close()
		plain, _ := json.Marshal(s)
		sum := sha256.Sum256(plain)
		if e != nil || !bytes.Equal(raw, plain) || len(raw) != envelope.ExpandedBytes || hex.EncodeToString(sum[:]) != envelope.SHA256 {
			t.Fatal("incomplete transmission")
		}
	}
	if _, err := syncBody(s); err == nil {
		t.Fatal("50001 accepted")
	}
}

func TestPackedResultIntegrity(t *testing.T) {
	raw := []byte(`{"schemaVersion":1,"status":"complete"}`)
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(raw)
	w.Close()
	sum := sha256.Sum256(raw)
	pack := func(payload []byte, n int, sha string) []byte {
		data, _ := json.Marshal(map[string]any{"schemaVersion": 2, "format": "gzip-json-v1", "expandedBytes": n, "sha256": sha, "parts": []string{base64.StdEncoding.EncodeToString(payload)}})
		return data
	}
	digest := hex.EncodeToString(sum[:])
	packed := buf.Bytes()
	for _, input := range [][]byte{raw, pack(packed, len(raw), digest)} {
		got, err := unpackResult(context.Background(), input)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatal("cannot read complete report", err)
		}
	}
	for _, bad := range [][]byte{pack(packed, len(raw)-1, digest), pack(packed, len(raw), ""), pack(packed[:len(packed)-2], len(raw), digest), pack(append(bytes.Clone(packed), 0), len(raw), digest), pack(packed, inventory.MaxCheckBytes+1, digest)} {
		if _, err := unpackResult(context.Background(), bad); err == nil {
			t.Fatal("accepted incomplete or corrupt report")
		}
	}
}

func TestBusyRetryUsesSameWriteAndHonorsDeadline(t *testing.T) {
	const writeID = "0000000000000001"
	attempts := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		data, _ := io.ReadAll(r.Body)
		if r.Header.Get("If-Match") != "0" || r.Header.Get("Idempotency-Key") != writeID || string(data) != "{}" {
			t.Error("changed source write")
		}
		w.Header().Set("Content-Type", "application/json")
		if attempts == 1 || attempts == 3 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			fmt.Fprint(w, `{"error":"SYNC_BUSY"}`)
			return
		}
		fmt.Fprint(w, `{"schemaVersion":1}`)
	}))
	defer server.Close()
	client := NewClient(testCredentials(server.URL))
	client.http = server.Client()
	run := func(timeout time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		_, e := client.request(ctx, "PUT", "/test", []byte("{}"), map[string]string{"If-Match": "0", "Idempotency-Key": writeID})
		return e
	}
	start := time.Now()
	if e := run(10 * time.Second); e != nil || attempts != 2 || time.Since(start) < time.Second {
		t.Fatal("incorrect retry", e)
	}
	if e := run(time.Second); e == nil || attempts != 3 {
		t.Fatal("retry exceeded deadline")
	}
}

func TestLongCheckDescriptionDoesNotChangeCredentialOrInventoryLimits(t *testing.T) {
	raw := append([]byte(`{"description":"`), bytes.Repeat([]byte("d"), 64000)...)
	raw = append(raw, []byte(`"}`)...)
	ctx := context.Background()
	if inventory.ValidateCheck(ctx, raw) != nil || inventory.ValidateJSON(ctx, raw) == nil || inventory.ValidateSBOM(ctx, raw) == nil {
		t.Fatal("unexpected per-format string limits")
	}
}

func TestExpandedCheckByteBoundary(t *testing.T) {
	raw := append([]byte(`{"schemaVersion":1,"values":[`), bytes.Repeat(append([]byte{'"'}, append(bytes.Repeat([]byte{'a'}, 8192), '"', ',')...), 3600)...)
	raw = append(raw, []byte(`0]}`)...)
	if len(raw) <= 24<<20 {
		t.Fatal("fixture too small")
	}
	pack := func(payload []byte) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		w.Write(payload)
		w.Close()
		var parts []string
		for buf.Len() > 0 {
			parts = append(parts, base64.StdEncoding.EncodeToString(buf.Next(9216)))
		}
		sum := sha256.Sum256(payload)
		data, _ := json.Marshal(map[string]any{"schemaVersion": 2, "format": "gzip-json-v1", "expandedBytes": len(payload), "sha256": hex.EncodeToString(sum[:]), "parts": parts})
		return data
	}
	got, err := unpackResult(context.Background(), pack(raw))
	if err != nil || !bytes.Equal(raw, got) {
		t.Fatal("report dropped", err)
	}
}

func TestGatewayBurstRetriesWithoutReplacingQuotaBackoff(t *testing.T) {
	var attempts int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.Header().Set("Content-Type", "application/json")
		if attempts == 2 {
			fmt.Fprint(w, `{"schemaVersion":1}`)
			return
		}
		if attempts == 3 {
			w.Header().Set("Retry-After", "60")
		}
		w.WriteHeader(429)
		fmt.Fprint(w, `{"message":"Too Many Requests"}`)
	}))
	defer server.Close()
	client := NewClient(testCredentials(server.URL))
	client.http = server.Client()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if _, err := client.request(ctx, "GET", "/test", nil, nil); err != nil || attempts != 2 {
		t.Fatal("gateway recovery", err)
	}
	if _, err := client.request(ctx, "GET", "/test", nil, nil); err == nil || attempts != 3 {
		t.Fatal("quota must be respected")
	}
}

func TestOnlyTemporarySyncContentionHasAnExtendedRetryBudget(t *testing.T) {
	busy := []byte(`{"error":"SYNC_BUSY"}`)
	burst := []byte(`{"message":"Too Many Requests"}`)
	for _, method := range []string{"GET", "PUT"} {
		for n := 0; n <= 10; n++ {
			want := 2 * time.Second
			if n == 10 {
				want = 0
			}
			if retryDelay(method, "2", busy, n) != want || retryDelay(method, "", burst, n) != want {
				t.Fatalf("attempt %d", n)
			}
		}
	}
	for _, c := range []struct {
		m, h string
		b    []byte
	}{
		{"POST", "2", busy}, {"GET", "60", busy}, {"PUT", "2", []byte(`{"error":"RATE_LIMITED"}`)}, {"PUT", "", busy}, {"GET", "0", burst}, {"PUT", "1", nil},
	} {
		if retryDelay(c.m, c.h, c.b, 2) != 0 {
			t.Fatal("extended ordinary retry", c)
		}
	}
}
