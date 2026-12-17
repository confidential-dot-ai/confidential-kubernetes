package overenc

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

var update = flag.Bool("update", false, "regenerate the golden vector files under testdata")

func testTranscriptHash(fill byte) []byte {
	return bytes.Repeat([]byte{fill}, sha512.Size384)
}

func testSessionID(fill byte) []byte {
	return bytes.Repeat([]byte{fill}, SessionIDBytes)
}

// TestHandshakeAgreement: the two ends of an X-Wing exchange agree on the
// session only under the same transcript and an untampered ciphertext. A
// disagreement surfaces as an authentication failure, never as an error from
// decapsulation.
func TestHandshakeAgreement(t *testing.T) {
	tests := []struct {
		name            string
		holderHash      []byte
		tamperCT        bool
		wantOpenFailure bool
	}{
		{name: "agreed", holderHash: testTranscriptHash(0xA5)},
		{name: "mismatched transcript", holderHash: testTranscriptHash(0x5A), wantOpenFailure: true},
		{name: "tampered ciphertext", holderHash: testTranscriptHash(0xA5), tamperCT: true, wantOpenFailure: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ck, err := GenerateClientKey()
			if err != nil {
				t.Fatal(err)
			}
			ct, serverSS, err := Encapsulate(ck.EncapsulationKey())
			if err != nil {
				t.Fatal(err)
			}
			if tc.tamperCT {
				ct = bytes.Clone(ct)
				ct[0] ^= 0xff
			}
			holderSS, err := ck.Decapsulate(ct)
			if err != nil {
				t.Fatalf("Decapsulate() = %v, want implicit rejection at worst", err)
			}
			id := testSessionID(0x0F)
			server, err := NewServerSession(serverSS, testTranscriptHash(0xA5), id)
			if err != nil {
				t.Fatal(err)
			}
			holder, err := NewHolder(holderSS, tc.holderHash, id)
			if err != nil {
				t.Fatal(err)
			}
			sealed, err := holder.SealRequest([]byte("hello pq"))
			if err != nil {
				t.Fatal(err)
			}
			opened, err := server.OpenRequest(sealed.Body)
			if tc.wantOpenFailure {
				if !errors.Is(err, ErrAuthenticationFailed) {
					t.Fatalf("OpenRequest() = %v, want %v", err, ErrAuthenticationFailed)
				}
				return
			}
			if err != nil || string(opened.Plaintext) != "hello pq" {
				t.Fatalf("OpenRequest() = %q, %v, want %q", opened.Plaintext, err, "hello pq")
			}
			if !bytes.Equal(server.Exporter(), holder.Exporter()) || len(server.Exporter()) != ExporterBytes {
				t.Fatalf("exporters = %x and %x, want one %d-byte value", server.Exporter(), holder.Exporter(), ExporterBytes)
			}
		})
	}
}

func TestKeyAgreementRejectsWrongSizes(t *testing.T) {
	ck, err := GenerateClientKey()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		run     func() error
		wantErr string
	}{
		{
			name: "encapsulation key short",
			run: func() error {
				_, _, err := Encapsulate(make([]byte, 10))
				return err
			},
			wantErr: "encapsulation key must be 1216 bytes, got 10",
		},
		{
			name: "ciphertext short",
			run: func() error {
				_, err := ck.Decapsulate(make([]byte, 10))
				return err
			},
			wantErr: "ciphertext must be 1120 bytes, got 10",
		},
		{
			name: "seed short",
			run: func() error {
				_, err := NewClientKeyFromSeed(make([]byte, 16))
				return err
			},
			wantErr: "seed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.run()
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// handshakeVectors is the cross-language golden vector for the handshake:
// X-Wing decapsulation from a fixed seed and recorded ciphertext, the identity
// transcript, and the session secrets. tunnel_v2_vectors.json takes over from
// the session secrets. c8s-verify-js consumes the identical file.
type handshakeVectors struct {
	Description    string              `json:"description"`
	FrontDoorMode  types.FrontDoorMode `json:"front_door_mode"`
	XWingSeed      string              `json:"xwing_seed_hex"`
	XWingEK        string              `json:"xwing_ek_hex"`
	XWingCT        string              `json:"xwing_ct_hex"`
	SharedSecret   string              `json:"shared_secret_hex"`
	LeafDER        string              `json:"leaf_der_hex"`
	CADER          string              `json:"ca_der_hex"`
	Nonce          string              `json:"nonce_hex"`
	SessionID      string              `json:"session_id_hex"`
	RouteDigest    string              `json:"route_digest_hex"`
	TranscriptHash string              `json:"transcript_hash_hex"`
	RequestSecret  string              `json:"request_secret_hex"`
	Exporter       string              `json:"exporter_hex"`
}

const handshakeVectorsPath = "testdata/attest_pq_handshake_vectors.json"

// TestHandshakeGoldenVectors pins the handshake: everything downstream of the
// recorded X-Wing ciphertext is deterministic, so it is reproduced from the
// vector file and compared field by field. Run with -update after a
// deliberate contract change, and update the copy in c8s-verify-js.
func TestHandshakeGoldenVectors(t *testing.T) {
	if *update {
		writeHandshakeVectors(t)
	}
	raw, err := os.ReadFile(filepath.Clean(handshakeVectorsPath))
	if err != nil {
		t.Fatalf("read %s (generate with -update): %v", handshakeVectorsPath, err)
	}
	var pinned handshakeVectors
	if err := json.Unmarshal(raw, &pinned); err != nil {
		t.Fatal(err)
	}
	if got := deriveHandshakeVectors(t, mustHex(t, pinned.XWingSeed), mustHex(t, pinned.XWingCT)); got != pinned {
		gotJSON, _ := json.MarshalIndent(got, "", "  ")
		t.Fatalf("derived vectors =\n%s\nwant\n%s", gotJSON, raw)
	}
}

// deriveHandshakeVectors derives the vectors from the client key's seed and
// the server's ciphertext, over fixed transcript inputs.
func deriveHandshakeVectors(t *testing.T, seed, ct []byte) handshakeVectors {
	t.Helper()
	ck, err := NewClientKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := ck.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, caDER := []byte("leaf-der"), []byte("ca-der")
	nonce := bytes.Repeat([]byte{0x33}, 32)
	sessionID := bytes.Repeat([]byte{0x44}, SessionIDBytes)
	routeDigest := bytes.Repeat([]byte{0x55}, RouteDigestBytes)
	th, err := IdentityTranscriptHash(types.FrontDoorModeTA, ck.EncapsulationKey(), ct, sessionID, nonce, leafDER, caDER, routeDigest)
	if err != nil {
		t.Fatal(err)
	}
	requestSecret, exporter, err := deriveSessionSecrets(ss, th, hkdfInfoRequestSecret)
	if err != nil {
		t.Fatal(err)
	}
	return handshakeVectors{
		Description:    "c8s attest-pq handshake golden vector: X-Wing decapsulation from seed, identity transcript, and the session secrets derived from them. Shared verbatim with c8s-verify-js.",
		FrontDoorMode:  types.FrontDoorModeTA,
		XWingSeed:      hex.EncodeToString(seed),
		XWingEK:        hex.EncodeToString(ck.EncapsulationKey()),
		XWingCT:        hex.EncodeToString(ct),
		SharedSecret:   hex.EncodeToString(ss),
		LeafDER:        hex.EncodeToString(leafDER),
		CADER:          hex.EncodeToString(caDER),
		Nonce:          hex.EncodeToString(nonce),
		SessionID:      hex.EncodeToString(sessionID),
		RouteDigest:    hex.EncodeToString(routeDigest),
		TranscriptHash: hex.EncodeToString(th),
		RequestSecret:  hex.EncodeToString(requestSecret),
		Exporter:       hex.EncodeToString(exporter),
	}
}

// writeHandshakeVectors regenerates the vector file. Only the server's
// encapsulation draws randomness, so an existing file's seed and ciphertext
// are kept and a contract change re-derives only what depends on them.
func writeHandshakeVectors(t *testing.T) {
	t.Helper()
	var seed, ct []byte
	if raw, err := os.ReadFile(handshakeVectorsPath); err == nil {
		var old handshakeVectors
		if err := json.Unmarshal(raw, &old); err != nil {
			t.Fatal(err)
		}
		seed, ct = mustHex(t, old.XWingSeed), mustHex(t, old.XWingCT)
	} else {
		seed = make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			t.Fatal(err)
		}
		ck, err := NewClientKeyFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		if ct, _, err = Encapsulate(ck.EncapsulationKey()); err != nil {
			t.Fatal(err)
		}
	}
	out, err := json.MarshalIndent(deriveHandshakeVectors(t, seed, ct), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(handshakeVectorsPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
