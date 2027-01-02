package taproof

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/transcript"
)

// Bump with the transcript tests' specCommit: re-copy test-vectors/ta-proof-checks.json, then update this digest.
const taProofChecksSHA256 = "44a4967ad59088c7fac07f878c172d99fd9732bf33bea7d2a1557b7cd65c237b"

// The transcript package's tests pin this copy of test-vectors/ta-bindings.json.
const (
	taBindingsPath   = "../../pkg/transcript/testdata/ta-bindings.json"
	taBindingsSHA256 = "c28691fe2b28fe1c65793c771acd9b70a0f198e347c935b22025d98e5aac803d"
)

// The vectors do not carry replica_slots; 3 admits every slot they use.
const vectorReplicaSlots = 3

const concurrentResponses = 16

var (
	issuedAt  = time.Unix(1_800_000_000, 0)
	notAfter  = issuedAt.Add(time.Minute)
	expiredAt = notAfter.Add(time.Second)
)

var errQuoteRefused = errors.New("the quote does not authenticate")

type proofCheckCase struct {
	Name  string `json:"name"`
	Input struct {
		Proof      string           `json:"proof"`
		Evidence   string           `json:"evidence"`
		Possession string           `json:"possession"`
		Attempts   []releaseAttempt `json:"attempts"`
	} `json:"input"`
	Expected json.RawMessage `json:"expected"`
}

type releaseAttempt struct {
	Fresh             bool       `json:"fresh"`
	EvidenceValid     bool       `json:"evidence_valid"`
	PossessionValid   bool       `json:"possession_valid"`
	Quorum            bool       `json:"quorum"`
	BindingsCurrent   bool       `json:"bindings_current"`
	BuildAccepted     bool       `json:"build_accepted"`
	ProofConnection   string     `json:"proof_connection"`
	ReleaseConnection string     `json:"release_connection"`
	State             proofState `json:"state"`
}

type proofState struct {
	ClusterID        string     `json:"cluster_id"`
	Slot             uint32     `json:"slot"`
	MemberSPKISHA256 hexBytes   `json:"member_spki_sha256"`
	Genesis          hexBytes   `json:"genesis"`
	PublicHead       vectorHead `json:"public_head"`
	PrivateHead      vectorHead `json:"private_head"`
}

type vectorHead struct {
	Seq  uint64   `json:"seq"`
	Hash hexBytes `json:"hash"`
}

// vectorProof is a ta-bindings case that gives an operation's inputs, with
// the report data and member message it yields.
type vectorProof struct {
	proofState
	Operation     string   `json:"operation"`
	Exporter      hexBytes `json:"exporter_hex"`
	Nonce         hexBytes `json:"nonce_hex"`
	MeshCA        hexBytes `json:"ca_spki_sha256"`
	reportData    [64]byte
	memberMessage []byte
}

type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	*h = b
	return err
}

// proverKey signs every test proof; the vectors' member key hashes are synthetic.
var proverKey = generateKey(elliptic.P256())

func TestProofCheckVectors(t *testing.T) {
	proofs := readVectorProofs(t)
	var vectors struct {
		Cases []proofCheckCase `json:"cases"`
	}
	readPinned(t, "testdata/ta-proof-checks.json", taProofChecksSHA256, &vectors)
	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if c.checksRelease() {
				requireReleaseAttempts(t, proofNamed(t, proofs, c.Input.Proof), c)
				return
			}
			requireProofCheck(t, proofs, c)
		})
	}
}

func TestHandoffRefusesRetryAfterFailedQuote(t *testing.T) {
	v := proofNamed(t, readVectorProofs(t), "handoff-slot-0")
	ch := v.handoff()
	failedQuote := func() ([64]byte, error) { return v.reportData, errQuoteRefused }
	if _, err := ch.Respond(v.connection("A"), issuedAt, response(t, v.memberMessage, failedQuote)); !errors.Is(err, errQuoteRefused) {
		t.Fatalf("first response error = %v, want %v", err, errQuoteRefused)
	}
	if _, err := ch.Respond(v.connection("A"), issuedAt, response(t, v.memberMessage, v.quote)); !errors.Is(err, errChallengeSpent) {
		t.Fatalf("retry error = %v, want %v", err, errChallengeSpent)
	}
}

func TestHandoffAcceptsOneOfConcurrentResponses(t *testing.T) {
	v := proofNamed(t, readVectorProofs(t), "handoff-slot-0")
	ch := v.handoff()
	r := response(t, v.memberMessage, v.quote)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range concurrentResponses {
		wg.Go(func() {
			if _, err := ch.Respond(v.connection("A"), issuedAt, r); err == nil {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if n := accepted.Load(); n != 1 {
		t.Fatalf("accepted %d concurrent responses, want 1", n)
	}
}

func TestHandoffRefusesLateOrRelayedResponse(t *testing.T) {
	v := proofNamed(t, readVectorProofs(t), "handoff-slot-0")
	r := response(t, v.memberMessage, v.quote)
	late, relayed := v.handoff(), v.handoff()
	if _, err := late.Respond(v.connection("A"), expiredAt, r); !errors.Is(err, errChallengeExpired) {
		t.Fatalf("late response error = %v, want %v", err, errChallengeExpired)
	}
	if _, err := relayed.Respond(v.connection("B"), issuedAt, r); !errors.Is(err, errOtherConnection) {
		t.Fatalf("relayed response error = %v, want %v", err, errOtherConnection)
	}
	if _, err := late.Respond(v.connection("A"), issuedAt, r); !errors.Is(err, errChallengeSpent) {
		t.Fatalf("retry after a late response error = %v, want %v", err, errChallengeSpent)
	}
	if _, err := relayed.Respond(v.connection("A"), issuedAt, r); !errors.Is(err, errChallengeSpent) {
		t.Fatalf("retry after a relayed response error = %v, want %v", err, errChallengeSpent)
	}
}

func TestFoundingAcceptsResponseAtNotAfter(t *testing.T) {
	v := proofNamed(t, readVectorProofs(t), "founding-slot-0")
	proof, err := v.founding().Respond(v.connection("A"), notAfter, v.vectorMember(), v.meshCA(), response(t, v.memberMessage, v.quote))
	if err != nil {
		t.Fatalf("response at NotAfter refused: %v", err)
	}
	if proof.member != v.vectorMember() || *proof.meshCASPKISHA256 != *v.meshCA() {
		t.Fatal("founding proof does not name the proven member and mesh CA keys")
	}
}

func TestFoundingRefusesRetryAfterFailedPossession(t *testing.T) {
	v := proofNamed(t, readVectorProofs(t), "founding-slot-0")
	ch := v.founding()
	if _, err := ch.Respond(v.connection("A"), issuedAt, v.vectorMember(), v.meshCA(), response(t, []byte("an unrelated message"), v.quote)); !errors.Is(err, errMemberSignature) {
		t.Fatalf("first response error = %v, want %v", err, errMemberSignature)
	}
	if _, err := ch.Respond(v.connection("A"), issuedAt, v.vectorMember(), v.meshCA(), response(t, v.memberMessage, v.quote)); !errors.Is(err, errChallengeSpent) {
		t.Fatalf("retry error = %v, want %v", err, errChallengeSpent)
	}
}

func TestFoundingRefusesLateOrRelayedResponse(t *testing.T) {
	v := proofNamed(t, readVectorProofs(t), "founding-slot-0")
	r := response(t, v.memberMessage, v.quote)
	late, relayed := v.founding(), v.founding()
	if _, err := late.Respond(v.connection("A"), expiredAt, v.vectorMember(), v.meshCA(), r); !errors.Is(err, errChallengeExpired) {
		t.Fatalf("late response error = %v, want %v", err, errChallengeExpired)
	}
	if _, err := relayed.Respond(v.connection("B"), issuedAt, v.vectorMember(), v.meshCA(), r); !errors.Is(err, errOtherConnection) {
		t.Fatalf("relayed response error = %v, want %v", err, errOtherConnection)
	}
	if _, err := late.Respond(v.connection("A"), issuedAt, v.vectorMember(), v.meshCA(), r); !errors.Is(err, errChallengeSpent) {
		t.Fatalf("retry after a late response error = %v, want %v", err, errChallengeSpent)
	}
	if _, err := relayed.Respond(v.connection("A"), issuedAt, v.vectorMember(), v.meshCA(), r); !errors.Is(err, errChallengeSpent) {
		t.Fatalf("retry after a relayed response error = %v, want %v", err, errChallengeSpent)
	}
}

func TestRefusesReportDataWithNonZeroPadding(t *testing.T) {
	v := proofNamed(t, readVectorProofs(t), "founding-slot-0")
	padded := v.reportData
	padded[len(padded)-1] = 1
	quote := func() ([64]byte, error) { return padded, nil }
	if _, err := v.founding().Respond(v.connection("A"), issuedAt, v.vectorMember(), v.meshCA(), response(t, v.memberMessage, quote)); !errors.Is(err, errReportData) {
		t.Fatalf("non-zero padding error = %v, want %v", err, errReportData)
	}
}

func TestIssueDrawsFreshNonces(t *testing.T) {
	v := proofNamed(t, readVectorProofs(t), "handoff-slot-0")
	first, second := IssueFounding(v.scope()), IssueFounding(v.scope())
	if first.Value() == second.Value() || first.Value() == [32]byte{} {
		t.Fatal("founding challenges are not fresh nonces")
	}
	firstHandoff, secondHandoff := IssueHandoff(v.scope(), v.vectorMember(), v.snapshot()), IssueHandoff(v.scope(), v.vectorMember(), v.snapshot())
	if firstHandoff.Value() == secondHandoff.Value() {
		t.Fatal("handoff challenges do not draw fresh nonces")
	}
}

func TestHandoffChallengeFormatRedactsNonce(t *testing.T) {
	ch := proofNamed(t, readVectorProofs(t), "handoff-slot-0").handoff()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q"} {
		if fmt.Sprintf(verb, ch) != "taproof.HandoffChallenge{nonce redacted}" {
			t.Errorf("%s does not redact the nonce", verb)
		}
	}
}

func TestHandoffReleaseSucceedsOnce(t *testing.T) {
	v := proofNamed(t, readVectorProofs(t), "handoff-slot-0")
	proof := v.provenHandoff(t)
	confirmed := confirmation(v.confirmedAttempt())
	if err := proof.Release(v.connection("A"), issuedAt, confirmed); err != nil {
		t.Fatalf("release refused: %v", err)
	}
	if err := proof.Release(v.connection("A"), issuedAt, confirmed); !errors.Is(err, errProofUsed) {
		t.Fatalf("second release error = %v, want %v", err, errProofUsed)
	}
}

func TestHandoffReleaseRefusalUsesProof(t *testing.T) {
	v := proofNamed(t, readVectorProofs(t), "handoff-slot-0")
	confirmed := confirmation(v.confirmedAttempt())
	unconfirmed := confirmed
	unconfirmed.FreshQuorum = false
	refusals := []struct {
		name     string
		exporter [32]byte
		now      time.Time
		conf     Confirmation
		want     error
	}{
		{
			name:     "other connection",
			exporter: v.connection("B"),
			now:      issuedAt,
			conf:     confirmed,
			want:     errOtherConnection,
		},
		{
			name:     "expired",
			exporter: v.connection("A"),
			now:      expiredAt,
			conf:     confirmed,
			want:     errChallengeExpired,
		},
		{
			name:     "no quorum",
			exporter: v.connection("A"),
			now:      issuedAt,
			conf:     unconfirmed,
			want:     errUnconfirmed,
		},
	}
	for _, r := range refusals {
		t.Run(r.name, func(t *testing.T) {
			proof := v.provenHandoff(t)
			if err := proof.Release(r.exporter, r.now, r.conf); !errors.Is(err, r.want) {
				t.Fatalf("release error = %v, want %v", err, r.want)
			}
			if err := proof.Release(v.connection("A"), issuedAt, confirmed); !errors.Is(err, errProofUsed) {
				t.Fatalf("second release error = %v, want %v", err, errProofUsed)
			}
		})
	}
}

func TestNewMemberKeyHashesSPKIDER(t *testing.T) {
	der, err := x509.MarshalPKIXPublicKey(&proverKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	member, err := NewMemberKey(&proverKey.PublicKey)
	if err != nil || member.spkiSHA256 != sha256.Sum256(der) {
		t.Fatal("member key hash is not the SHA-256 of its SPKI DER")
	}
	if _, err := NewMemberKey(&generateKey(elliptic.P384()).PublicKey); !errors.Is(err, errMemberKey) {
		t.Fatalf("P-384 key error = %v, want %v", err, errMemberKey)
	}
}

func (c proofCheckCase) checksRelease() bool {
	return c.Input.Attempts != nil
}

func requireProofCheck(t *testing.T, proofs map[string]vectorProof, c proofCheckCase) {
	t.Helper()
	var want bool
	decodeStrict(t, "expected", c.Expected, &want)
	v := proofNamed(t, proofs, c.Input.Proof)
	r := response(t, proofNamed(t, proofs, c.Input.Possession).memberMessage, proofNamed(t, proofs, c.Input.Evidence).quote)
	if got := respond(t, v, r) == nil; got != want {
		t.Fatalf("proof accepted: %v, want %v", got, want)
	}
}

func respond(t *testing.T, v vectorProof, r Response) error {
	t.Helper()
	switch v.Operation {
	case "founding":
		_, err := v.founding().Respond(v.connection("A"), issuedAt, v.vectorMember(), v.meshCA(), r)
		return err
	case "handoff":
		_, err := v.handoff().Respond(v.connection("A"), issuedAt, r)
		return err
	}
	t.Fatal("proof names neither a founding nor a handoff case")
	return nil
}

// requireReleaseAttempts replays every attempt on one challenge, so only the
// first can spend it.
func requireReleaseAttempts(t *testing.T, v vectorProof, c proofCheckCase) {
	t.Helper()
	var want []bool
	decodeStrict(t, "expected", c.Expected, &want)
	if len(want) != len(c.Input.Attempts) {
		t.Fatal("expected does not give one release per attempt")
	}
	ch := v.handoff()
	for i, a := range c.Input.Attempts {
		if got := released(t, v, ch, a); got != want[i] {
			t.Fatalf("attempt %d released: %v, want %v", i, got, want[i])
		}
	}
}

func released(t *testing.T, v vectorProof, ch *HandoffChallenge, a releaseAttempt) bool {
	t.Helper()
	now := issuedAt
	if !a.Fresh {
		now = expiredAt
	}
	proof, err := ch.Respond(v.connection(a.ProofConnection), now, attemptResponse(t, v, a))
	if err != nil {
		return false
	}
	return proof.Release(v.connection(a.ReleaseConnection), now, confirmation(a)) == nil
}

func attemptResponse(t *testing.T, v vectorProof, a releaseAttempt) Response {
	t.Helper()
	message, quote := v.memberMessage, v.quote
	if !a.PossessionValid {
		message = []byte("an unrelated message")
	}
	if !a.EvidenceValid {
		quote = func() ([64]byte, error) { return [64]byte{}, errQuoteRefused }
	}
	return response(t, message, quote)
}

func confirmation(a releaseAttempt) Confirmation {
	return Confirmation{
		ClusterID:        a.State.ClusterID,
		Slot:             a.State.Slot,
		MemberSPKISHA256: [32]byte(a.State.MemberSPKISHA256),
		Snapshot:         a.State.snapshot(),
		FreshQuorum:      a.Quorum,
		BindingsCurrent:  a.BindingsCurrent,
		BuildAccepted:    a.BuildAccepted,
	}
}

func (s proofState) snapshot() transcript.TAHandoffSnapshot {
	return transcript.TAHandoffSnapshot{
		Genesis: [32]byte(s.Genesis),
		Public: transcript.Head{
			Seq:  s.PublicHead.Seq,
			Hash: [32]byte(s.PublicHead.Hash),
		},
		Private: transcript.Head{
			Seq:  s.PrivateHead.Seq,
			Hash: [32]byte(s.PrivateHead.Hash),
		},
	}
}

func (v vectorProof) founding() *FoundingChallenge {
	return issueFounding(v.scope(), [32]byte(v.Nonce))
}

func (v vectorProof) handoff() *HandoffChallenge {
	return issueHandoff(v.scope(), v.vectorMember(), v.snapshot(), [32]byte(v.Nonce))
}

// provenHandoff is the proof of a passing response on connection A.
func (v vectorProof) provenHandoff(t *testing.T) *HandoffProof {
	t.Helper()
	proof, err := v.handoff().Respond(v.connection("A"), issuedAt, response(t, v.memberMessage, v.quote))
	if err != nil {
		t.Fatalf("response refused: %v", err)
	}
	return proof
}

// confirmedAttempt confirms the challenged state with every release condition met.
func (v vectorProof) confirmedAttempt() releaseAttempt {
	return releaseAttempt{
		Quorum:          true,
		BindingsCurrent: true,
		BuildAccepted:   true,
		State:           v.proofState,
	}
}

func (v vectorProof) scope() Scope {
	return Scope{
		Exporter:     v.connection("A"),
		ClusterID:    v.ClusterID,
		Slot:         v.Slot,
		ReplicaSlots: vectorReplicaSlots,
		NotAfter:     notAfter,
	}
}

// vectorMember pairs proverKey with the vector's synthetic member key hash.
func (v vectorProof) vectorMember() MemberKey {
	return MemberKey{
		key:        &proverKey.PublicKey,
		spkiSHA256: [32]byte(v.MemberSPKISHA256),
	}
}

func (v vectorProof) meshCA() *[32]byte {
	return (*[32]byte)(v.MeshCA)
}

// connection is the named connection's exporter: A is the vector's, any other
// name differs from it.
func (v vectorProof) connection(name string) [32]byte {
	exporter := [32]byte(v.Exporter)
	if name != "A" {
		exporter[0] ^= 1
	}
	return exporter
}

func (v vectorProof) quote() ([64]byte, error) {
	return v.reportData, nil
}

// response signs message with proverKey.
func response(t *testing.T, message []byte, quote func() ([64]byte, error)) Response {
	t.Helper()
	digest := sha256.Sum256(message)
	signature, err := ecdsa.SignASN1(rand.Reader, proverKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return Response{
		MemberSignature:   signature,
		AuthenticateQuote: quote,
	}
}

func generateKey(curve elliptic.Curve) *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		panic(err)
	}
	return key
}

// readVectorProofs reads the ta-bindings cases that give an operation's inputs, by name.
func readVectorProofs(t *testing.T) map[string]vectorProof {
	t.Helper()
	var vectors struct {
		Cases []struct {
			Name     string          `json:"name"`
			Input    json.RawMessage `json:"input"`
			Expected json.RawMessage `json:"expected"`
		} `json:"cases"`
	}
	readPinned(t, taBindingsPath, taBindingsSHA256, &vectors)
	proofs := make(map[string]vectorProof)
	for _, c := range vectors.Cases {
		var v vectorProof
		if json.Unmarshal(c.Input, &v) != nil {
			t.Fatalf("%s input does not decode", c.Name)
		}
		if v.Operation == "" {
			continue
		}
		var want struct {
			ReportData    hexBytes `json:"report_data_hex"`
			MemberMessage []byte   `json:"member_message_b64"`
		}
		if json.Unmarshal(c.Expected, &want) != nil {
			t.Fatalf("%s expected does not decode", c.Name)
		}
		v.reportData, v.memberMessage = [64]byte(want.ReportData), want.MemberMessage
		proofs[c.Name] = v
	}
	return proofs
}

func proofNamed(t *testing.T, proofs map[string]vectorProof, name string) vectorProof {
	t.Helper()
	v, ok := proofs[name]
	if !ok {
		t.Fatalf("ta-bindings has no proof named %s", name)
	}
	return v
}

// INVARIANT: failures name the file or field, never its bytes.
func readPinned(t *testing.T, path, sha256Hex string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if digest := sha256.Sum256(data); hex.EncodeToString(digest[:]) != sha256Hex {
		t.Fatalf("%s is not the pinned copy", path)
	}
	decodeStrict(t, path, data, v)
}

// INVARIANT: failures name the field, never its bytes.
func decodeStrict(t *testing.T, field string, data []byte, v any) {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		t.Fatalf("%s does not decode", field)
	}
}
