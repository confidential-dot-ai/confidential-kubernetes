package transcript

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

// Bump: re-copy test-vectors/transcripts.json from the spec repo at a new commit, then update specCommit and specVectorsSHA256.
const (
	specCommit        = "0c56475593261e5c5c97decb8aa2ac47d0c2f415"
	specVectorsSHA256 = "9adc6b09a5b82609a1fad53b5d1838eb053f14d571efb258f245c0f7ae50f67a"
)

type vectorCase struct {
	Name     string          `json:"name"`
	Input    json.RawMessage `json:"input"`
	Expected json.RawMessage `json:"expected"`
}

type routerTranscriptInput struct {
	Binding        sessionBinding `json:"binding"`
	Head           vectorHead     `json:"head"`
	MeshLeafSHA256 string         `json:"mesh_leaf_sha256"`
	MeshCASHA256   string         `json:"mesh_ca_sha256"`
	Nonce          string         `json:"nonce"`
}

type sessionBinding struct {
	SessionMode        string           `json:"mode"`
	FrontDoorMode      string           `json:"front_door_mode"`
	ServingLeafSHA256  string           `json:"serving_leaf_sha256"`
	XWingEK            string           `json:"xwing_ek"`
	XWingCT            string           `json:"xwing_ct"`
	SessionID          string           `json:"session_id"`
	RequestedRouterKey *vectorRouterKey `json:"router_key"`
}

type routerKeyProofInput struct {
	MeshLeafSHA256 string          `json:"mesh_leaf_sha256"`
	RouterKey      vectorRouterKey `json:"router_key"`
}

type taTranscriptInput struct {
	ClusterID        string     `json:"cluster_id"`
	MeshCASPKISHA256 string     `json:"mesh_ca_spki_sha256"`
	Genesis          string     `json:"genesis"`
	Head             vectorHead `json:"head"`
	IssuedAt         uint64     `json:"issued_at"`
}

type taFreshnessInput struct {
	IssuedAt uint64 `json:"issued_at"`
	EvalTime int64  `json:"eval_time"`
}

type vectorHead struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

type vectorRouterKey struct {
	KeyID   string `json:"key_id"`
	XWingEK string `json:"xwing_ek"`
}

type transcriptExpected struct {
	PreimageB64   string `json:"preimage_b64"`
	SHA384        string `json:"sha384"`
	CallerDataHex string `json:"caller_data_hex"`
}

type routerTranscriptExpected struct {
	transcriptExpected
	IdentityProofSHA384 string `json:"identity_proof_sha384"`
}

type routerKeyProofExpected struct {
	MessageB64 string `json:"preimage_b64"`
}

func TestRouterTranscriptVectors(t *testing.T) {
	for _, c := range specVectorsOfStep(t, "router_transcript", 8) {
		t.Run(c.Name, func(t *testing.T) {
			var in routerTranscriptInput
			decodeJSON(t, "input", c.Input, &in)
			var want routerTranscriptExpected
			decodeJSON(t, "expected", c.Expected, &want)
			switch in.Binding.SessionMode {
			case "lb":
				requireLBTranscript(t, in, want)
			case "pq":
				requirePQTranscript(t, in, want)
			default:
				t.Fatalf("session mode %q is neither lb nor pq", in.Binding.SessionMode)
			}
		})
	}
}

func TestRouterKeyProofVector(t *testing.T) {
	c := specVectorsOfStep(t, "router_key_proof", 1)[0]
	var in routerKeyProofInput
	decodeJSON(t, "input", c.Input, &in)
	var want routerKeyProofExpected
	decodeJSON(t, "expected", c.Expected, &want)
	message := RouterKeyProofMessage(routerKeyFromVector(t, in.RouterKey), hex32(t, "mesh_leaf_sha256", in.MeshLeafSHA256))
	if !bytes.Equal(message, decodeBase64(t, "preimage_b64", want.MessageB64)) {
		t.Fatal("router key proof message differs from the vector")
	}
}

func TestTATranscriptVector(t *testing.T) {
	c := specVectorsOfStep(t, "ta_transcript", 1)[0]
	var in taTranscriptInput
	decodeJSON(t, "input", c.Input, &in)
	var want transcriptExpected
	decodeJSON(t, "expected", c.Expected, &want)
	claims := TAClaims{
		ClusterID:        in.ClusterID,
		MeshCASPKISHA256: hex32(t, "mesh_ca_spki_sha256", in.MeshCASPKISHA256),
		Genesis:          hex32(t, "genesis", in.Genesis),
		Head:             Head{Seq: in.Head.Seq, Hash: hex32(t, "head.hash", in.Head.Hash)},
		IssuedAt:         in.IssuedAt,
	}
	requireTranscript(t, want, taEvidencePreimage(claims), TAEvidence(claims))
}

func TestTAFreshnessVectors(t *testing.T) {
	for _, c := range specVectorsOfStep(t, "ta_freshness", 5) {
		t.Run(c.Name, func(t *testing.T) {
			var in taFreshnessInput
			decodeJSON(t, "input", c.Input, &in)
			var want bool
			decodeJSON(t, "expected", c.Expected, &want)
			if got := TAFresh(in.EvalTime, TAClaims{IssuedAt: in.IssuedAt}); got != want {
				t.Fatalf("TAFresh = %v, want %v", got, want)
			}
		})
	}
}

func TestTAFreshRejectsOutOfRangeTimes(t *testing.T) {
	cases := []struct {
		name     string
		evalTime int64
		issuedAt uint64
	}{
		{"eval time MinInt64", math.MinInt64, math.MaxInt64},
		{"eval time MinInt64+100", math.MinInt64 + 100, math.MaxInt64},
		{"issued at above MaxInt64", math.MaxInt64, math.MaxInt64 + 1},
		{"issued at MaxUint64", 1000, math.MaxUint64},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if TAFresh(c.evalTime, TAClaims{IssuedAt: c.issuedAt}) {
				t.Fatal("TAFresh accepted an out-of-range time")
			}
		})
	}
}

func TestAppendLengthPrefixed(t *testing.T) {
	if got := appendLengthPrefixed([]byte{0xaa}, nil); !bytes.Equal(got, []byte{0xaa, 0, 0, 0, 0}) {
		t.Fatalf("empty field appends % x, want aa 00 00 00 00", got)
	}
	got := appendLengthPrefixed(nil, make([]byte, 0x010203))
	if len(got) != 4+0x010203 || !bytes.Equal(got[:4], []byte{0x00, 0x01, 0x02, 0x03}) {
		t.Fatal("a 0x010203-byte field is not framed with the big-endian length 00 01 02 03")
	}
}

func requireLBTranscript(t *testing.T, in routerTranscriptInput, want routerTranscriptExpected) {
	t.Helper()
	s := LBSession{
		FrontDoorMode:     types.FrontDoorMode(in.Binding.FrontDoorMode),
		Nonce:             [nonceBytes]byte(decodeBase64URL(t, "nonce", in.Nonce, nonceBytes)),
		ServingLeafSHA256: [sha256.Size]byte(decodeBase64URL(t, "serving_leaf_sha256", in.Binding.ServingLeafSHA256, sha256.Size)),
		MeshCerts:         meshCertsFromVector(t, in),
		HeadHash:          hex32(t, "head.hash", in.Head.Hash),
	}
	requireRouterTranscript(t, want, lbPreimage(s), LB(s))
}

func requirePQTranscript(t *testing.T, in routerTranscriptInput, want routerTranscriptExpected) {
	t.Helper()
	s := PQSession{
		FrontDoorMode: types.FrontDoorMode(in.Binding.FrontDoorMode),
		Nonce:         [nonceBytes]byte(decodeBase64URL(t, "nonce", in.Nonce, nonceBytes)),
		XWingEK:       [xwingEKBytes]byte(decodeBase64URL(t, "xwing_ek", in.Binding.XWingEK, xwingEKBytes)),
		XWingCT:       [xwingCTBytes]byte(decodeBase64URL(t, "xwing_ct", in.Binding.XWingCT, xwingCTBytes)),
		SessionID:     [sessionIDBytes]byte(decodeBase64URL(t, "session_id", in.Binding.SessionID, sessionIDBytes)),
		MeshCerts:     meshCertsFromVector(t, in),
		HeadHash:      hex32(t, "head.hash", in.Head.Hash),
	}
	if in.Binding.RequestedRouterKey != nil {
		k := routerKeyFromVector(t, *in.Binding.RequestedRouterKey)
		s.RequestedRouterKey = &k
	}
	requireRouterTranscript(t, want, pqPreimage(s), PQ(s))
}

func requireRouterTranscript(t *testing.T, want routerTranscriptExpected, preimage []byte, sum [sha512.Size384]byte) {
	t.Helper()
	requireTranscript(t, want.transcriptExpected, preimage, sum)
	if proofHash := sha512.Sum384(sum[:]); hex.EncodeToString(proofHash[:]) != want.IdentityProofSHA384 {
		t.Fatal("identity proof hash differs from the vector")
	}
}

func requireTranscript(t *testing.T, want transcriptExpected, preimage []byte, sum [sha512.Size384]byte) {
	t.Helper()
	if !bytes.Equal(preimage, decodeBase64(t, "preimage_b64", want.PreimageB64)) {
		t.Fatal("preimage differs from the vector")
	}
	if hex.EncodeToString(sum[:]) != want.SHA384 {
		t.Fatal("transcript differs from the vector")
	}
	if data := CallerData(sum); hex.EncodeToString(data[:]) != want.CallerDataHex {
		t.Fatal("caller data differs from the vector")
	}
}

func meshCertsFromVector(t *testing.T, in routerTranscriptInput) MeshCerts {
	t.Helper()
	return MeshCerts{
		LeafCertSHA256: hex32(t, "mesh_leaf_sha256", in.MeshLeafSHA256),
		CACertSHA256:   hex32(t, "mesh_ca_sha256", in.MeshCASHA256),
	}
}

func routerKeyFromVector(t *testing.T, k vectorRouterKey) RouterKey {
	t.Helper()
	return RouterKey{
		KeyID:   k.KeyID,
		XWingEK: [xwingEKBytes]byte(decodeBase64URL(t, "router_key.xwing_ek", k.XWingEK, xwingEKBytes)),
	}
}

func specVectorsOfStep(t *testing.T, step string, want int) []vectorCase {
	t.Helper()
	var cases []vectorCase
	for _, c := range readSpecVectors(t) {
		var in struct {
			Step string `json:"step"`
		}
		decodeJSON(t, "input", c.Input, &in)
		if in.Step == step {
			cases = append(cases, c)
		}
	}
	if len(cases) != want {
		t.Fatalf("step %s has %d cases, want %d", step, len(cases), want)
	}
	return cases
}

func readSpecVectors(t *testing.T) []vectorCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "transcripts.json"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != specVectorsSHA256 {
		t.Fatalf("testdata/transcripts.json is not the copy from spec commit %s", specCommit)
	}
	var vectors struct {
		Cases []vectorCase `json:"cases"`
	}
	decodeJSON(t, "testdata/transcripts.json", data, &vectors)
	return vectors.Cases
}

// INVARIANT: decode failures name the field, never its bytes.
func decodeJSON(t *testing.T, field string, data []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("%s does not decode", field)
	}
}

func hex32(t *testing.T, field, s string) [sha256.Size]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		t.Fatalf("%s is not 32 bytes of hex", field)
	}
	return [sha256.Size]byte(b)
}

func decodeBase64URL(t *testing.T, field, s string, size int) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != size {
		t.Fatalf("%s is not %d bytes of unpadded base64url", field, size)
	}
	return b
}

func decodeBase64(t *testing.T, field, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		t.Fatalf("%s is not padded base64", field)
	}
	return b
}
