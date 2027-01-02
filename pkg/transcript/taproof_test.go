package transcript

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

// Bump with specCommit: re-copy test-vectors/ta-bindings.json, then update taBindingsSHA256.
const taBindingsSHA256 = "c28691fe2b28fe1c65793c771acd9b70a0f198e347c935b22025d98e5aac803d"

// The vectors do not carry replica_slots; 3 admits every slot they use.
const taVectorReplicaSlots = 3

var (
	errUnknownOperation   = errors.New("operation is neither founding nor handoff")
	errMeshCAOnHandoff    = errors.New("a handoff input sets ca_spki_sha256")
	errSnapshotOnFounding = errors.New("a founding input sets genesis or a head")
)

type taProofInput struct {
	Operation        string     `json:"operation"`
	ExporterHex      string     `json:"exporter_hex"`
	NonceHex         string     `json:"nonce_hex"`
	ClusterID        string     `json:"cluster_id"`
	Slot             uint32     `json:"slot"`
	MemberSPKISHA256 string     `json:"member_spki_sha256"`
	MeshCASPKISHA256 *string    `json:"ca_spki_sha256"`
	Genesis          string     `json:"genesis"`
	PublicHead       vectorHead `json:"public_head"`
	PrivateHead      vectorHead `json:"private_head"`
}

type taChangedInput struct {
	Reference string                     `json:"reference"`
	Change    map[string]json.RawMessage `json:"change"`
}

type taProofExpected struct {
	Label                       string `json:"label"`
	ChallengeHex                string `json:"challenge_hex"`
	HandoffChallengePreimageB64 string `json:"challenge_preimage_b64"`
	PreimageB64                 string `json:"preimage_b64"`
	TranscriptHex               string `json:"transcript_hex"`
	ReportDataHex               string `json:"report_data_hex"`
	MemberMessageB64            string `json:"member_message_b64"`
	MemberDigestHex             string `json:"member_digest_hex"`
}

type taProofResult struct {
	label                    string
	handoffChallengePreimage []byte
	challenge                [sha256.Size]byte
	preimage                 []byte
	transcript               [sha512.Size384]byte
}

func TestTABindingVectors(t *testing.T) {
	cases := readTABindingVectors(t)
	inputs := make(map[string]json.RawMessage, len(cases))
	for _, c := range cases {
		inputs[c.Name] = c.Input
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			if isChangedInput(t, c.Input) {
				requireChangedInputVector(t, c, inputs)
				return
			}
			requireTAProofVector(t, c)
		})
	}
}

func TestTAProofRefusesSlotOutsideReplicaSlots(t *testing.T) {
	cases := []struct {
		name         string
		slot         uint32
		replicaSlots uint32
		wantErr      error
	}{
		{
			name:         "last slot",
			slot:         2,
			replicaSlots: 3,
			wantErr:      nil,
		},
		{
			name:         "slot equal to replica slots",
			slot:         3,
			replicaSlots: 3,
			wantErr:      errSlotOutOfRange,
		},
		{
			name:         "no replica slots",
			slot:         1,
			replicaSlots: 0,
			wantErr:      errSlotOutOfRange,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := TAProof{
				Slot:         c.slot,
				ReplicaSlots: c.replicaSlots,
			}
			if _, err := TAHandoff(p); !errors.Is(err, c.wantErr) {
				t.Fatalf("TAHandoff error = %v, want %v", err, c.wantErr)
			}
			if _, err := TAFounding(p, nil); !errors.Is(err, c.wantErr) {
				t.Fatalf("TAFounding error = %v, want %v", err, c.wantErr)
			}
		})
	}
}

func TestTAFoundingBindsMeshCAOnlyForSlotZero(t *testing.T) {
	meshCA := [sha256.Size]byte{1}
	slot0 := TAProof{
		Slot:         0,
		ReplicaSlots: taVectorReplicaSlots,
	}
	if _, err := TAFounding(slot0, nil); !errors.Is(err, errMissingMeshCA) {
		t.Fatalf("slot 0 without mesh CA: error = %v, want %v", err, errMissingMeshCA)
	}
	slot1 := TAProof{
		Slot:         1,
		ReplicaSlots: taVectorReplicaSlots,
	}
	if _, err := TAFounding(slot1, &meshCA); !errors.Is(err, errUnexpectedMeshCA) {
		t.Fatalf("slot 1 with mesh CA: error = %v, want %v", err, errUnexpectedMeshCA)
	}
}

func requireTAProofVector(t *testing.T, c vectorCase) {
	t.Helper()
	var want taProofExpected
	decodeStrictJSON(t, "expected", c.Expected, &want)
	got, err := computeTAProof(t, decodeTAProofInput(t, c.Input))
	if err != nil {
		t.Fatalf("vector input refused: %v", err)
	}
	if got.label != want.Label {
		t.Fatal("label differs from the vector")
	}
	if !bytes.Equal(got.handoffChallengePreimage, decodeBase64(t, "challenge_preimage_b64", want.HandoffChallengePreimageB64)) {
		t.Fatal("handoff challenge preimage differs from the vector")
	}
	if hex.EncodeToString(got.challenge[:]) != want.ChallengeHex {
		t.Fatal("challenge differs from the vector")
	}
	requireTranscript(t, transcriptExpected{
		PreimageB64:   want.PreimageB64,
		SHA384:        want.TranscriptHex,
		CallerDataHex: want.ReportDataHex,
	}, got.preimage, got.transcript)
	requireMemberMessage(t, want, got.transcript)
}

func requireMemberMessage(t *testing.T, want taProofExpected, transcript [sha512.Size384]byte) {
	t.Helper()
	message := TAMemberMessage(transcript)
	if !bytes.Equal(message, decodeBase64(t, "member_message_b64", want.MemberMessageB64)) {
		t.Fatal("member message differs from the vector")
	}
	if digest := sha256.Sum256(message); hex.EncodeToString(digest[:]) != want.MemberDigestHex {
		t.Fatal("member message digest differs from the vector")
	}
}

// requireChangedInputVector checks whether the changed input yields the
// reference proof; a refused input yields none.
func requireChangedInputVector(t *testing.T, c vectorCase, inputs map[string]json.RawMessage) {
	t.Helper()
	var change taChangedInput
	decodeStrictJSON(t, "input", c.Input, &change)
	var wantSameProof bool
	decodeJSON(t, "expected", c.Expected, &wantSameProof)
	reference, ok := inputs[change.Reference]
	if !ok {
		t.Fatal("reference names no vector case")
	}
	original, err := computeTAProof(t, decodeTAProofInput(t, reference))
	if err != nil {
		t.Fatalf("reference input refused: %v", err)
	}
	changed, err := computeTAProof(t, decodeTAProofInput(t, applyChange(t, reference, change.Change)))
	if sameProof := err == nil && changed.transcript == original.transcript; sameProof != wantSameProof {
		t.Fatalf("changed input yields the reference proof: %v, want %v", sameProof, wantSameProof)
	}
}

func computeTAProof(t *testing.T, in taProofInput) (taProofResult, error) {
	t.Helper()
	switch in.Operation {
	case "founding":
		return computeTAFounding(t, in)
	case "handoff":
		return computeTAHandoff(t, in)
	default:
		return taProofResult{}, errUnknownOperation
	}
}

func computeTAFounding(t *testing.T, in taProofInput) (taProofResult, error) {
	t.Helper()
	if hasHandoffSnapshot(in) {
		return taProofResult{}, errSnapshotOnFounding
	}
	p := taProofFromVector(t, in, hex32(t, "nonce_hex", in.NonceHex))
	meshCA := optionalHex32(t, "ca_spki_sha256", in.MeshCASPKISHA256)
	transcript, err := TAFounding(p, meshCA)
	if err != nil {
		return taProofResult{}, err
	}
	return taProofResult{
		label:      taFoundingLabel,
		challenge:  p.Challenge,
		preimage:   taProofPreimage(taFoundingLabel, p, meshCA),
		transcript: transcript,
	}, nil
}

func computeTAHandoff(t *testing.T, in taProofInput) (taProofResult, error) {
	t.Helper()
	if optionalHex32(t, "ca_spki_sha256", in.MeshCASPKISHA256) != nil {
		return taProofResult{}, errMeshCAOnHandoff
	}
	nonce := hex32(t, "nonce_hex", in.NonceHex)
	snapshot := taHandoffSnapshotFromVector(t, in)
	p := taProofFromVector(t, in, TAHandoffChallenge(nonce, snapshot))
	transcript, err := TAHandoff(p)
	if err != nil {
		return taProofResult{}, err
	}
	return taProofResult{
		label:                    taHandoffLabel,
		handoffChallengePreimage: taHandoffChallengePreimage(nonce, snapshot),
		challenge:                p.Challenge,
		preimage:                 taProofPreimage(taHandoffLabel, p, nil),
		transcript:               transcript,
	}, nil
}

func hasHandoffSnapshot(in taProofInput) bool {
	return in.Genesis != "" || in.PublicHead != (vectorHead{}) || in.PrivateHead != (vectorHead{})
}

func taProofFromVector(t *testing.T, in taProofInput, challenge [sha256.Size]byte) TAProof {
	t.Helper()
	return TAProof{
		Exporter:         hex32(t, "exporter_hex", in.ExporterHex),
		Challenge:        challenge,
		ClusterID:        in.ClusterID,
		Slot:             in.Slot,
		ReplicaSlots:     taVectorReplicaSlots,
		MemberSPKISHA256: hex32(t, "member_spki_sha256", in.MemberSPKISHA256),
	}
}

func taHandoffSnapshotFromVector(t *testing.T, in taProofInput) TAHandoffSnapshot {
	t.Helper()
	return TAHandoffSnapshot{
		Genesis: hex32(t, "genesis", in.Genesis),
		Public: Head{
			Seq:  in.PublicHead.Seq,
			Hash: hex32(t, "public_head.hash", in.PublicHead.Hash),
		},
		Private: Head{
			Seq:  in.PrivateHead.Seq,
			Hash: hex32(t, "private_head.hash", in.PrivateHead.Hash),
		},
	}
}

// optionalHex32 maps an absent or empty hash to nil, an empty mesh CA binding.
func optionalHex32(t *testing.T, field string, s *string) *[sha256.Size]byte {
	t.Helper()
	if s == nil || *s == "" {
		return nil
	}
	h := hex32(t, field, *s)
	return &h
}

func isChangedInput(t *testing.T, input json.RawMessage) bool {
	t.Helper()
	var fields map[string]json.RawMessage
	decodeJSON(t, "input", input, &fields)
	_, ok := fields["reference"]
	return ok
}

func decodeTAProofInput(t *testing.T, input []byte) taProofInput {
	t.Helper()
	var in taProofInput
	decodeStrictJSON(t, "input", input, &in)
	return in
}

func applyChange(t *testing.T, reference json.RawMessage, change map[string]json.RawMessage) []byte {
	t.Helper()
	var fields map[string]json.RawMessage
	decodeJSON(t, "reference input", reference, &fields)
	maps.Copy(fields, change)
	data, err := json.Marshal(fields)
	if err != nil {
		t.Fatal("changed input does not encode")
	}
	return data
}

func readTABindingVectors(t *testing.T) []vectorCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "ta-bindings.json"))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != taBindingsSHA256 {
		t.Fatalf("testdata/ta-bindings.json is not the copy from spec commit %s", specCommit)
	}
	var vectors struct {
		Cases []vectorCase `json:"cases"`
	}
	decodeStrictJSON(t, "testdata/ta-bindings.json", data, &vectors)
	return vectors.Cases
}

// INVARIANT: decode failures name the field, never its bytes.
func decodeStrictJSON(t *testing.T, field string, data []byte, v any) {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		t.Fatalf("%s does not decode", field)
	}
}
