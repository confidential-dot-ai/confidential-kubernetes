package taha

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/operatorauth"
)

// startWithEvidence collects genesis evidence from every pending slot (with CA
// binding on slot 0), signs genesis, and starts slot 0.
func (s *set) startWithEvidence(builds ...string) cdschain.Entry {
	s.t.Helper()
	if len(builds) == 0 {
		builds = []string{buildA}
	}
	g := cdschain.Genesis{Endpoints: endpoints(len(s.nodes)), OperatorKeys: s.opPEM}
	for slot, n := range s.nodes {
		p, err := n.PendingGenesis(context.Background(), slot == 0)
		if err != nil || p == nil {
			s.t.Fatalf("slot %d not pending: %v", slot, err)
		}
		if len(p.Evidence) == 0 {
			s.t.Fatalf("slot %d returned empty genesis evidence", slot)
		}
		g.Members = append(g.Members, p.Member)
		g.Evidence = append(g.Evidence, cdschain.MemberEvidence{Slot: slot, Evidence: p.Evidence})
		if slot == 0 {
			g.CAKey = p.CAKey
		}
	}
	for i, b := range builds {
		g.Accepted = append(g.Accepted, cdschain.Build{Measurements: b, Version: "v1.0.0"})
		_ = i
	}
	payload, _ := json.Marshal(g)
	s.genesis = s.sign(cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})
	if err := s.nodes[0].Start(Handoff{Entries: []cdschain.Entry{s.genesis}}); err != nil {
		s.t.Fatal(err)
	}
	return s.genesis
}

// A 3-replica set whose genesis carries per-slot TEE evidence verifies every
// item at genesis start and bootstraps all replicas via signed handoffs.
func TestGenesisWithEvidenceStartsAndBootstraps(t *testing.T) {
	s := newSet(t, 3)

	// HTTP GET /ha/genesis?ca=true binds CA key; without ca=true it uses zero ca_field.
	recCA := httptest.NewRecorder()
	s.node(0).handler.ServeHTTP(recCA, httptest.NewRequest(http.MethodGet, GenesisPath+"?ca=true", nil))
	if recCA.Code != http.StatusOK {
		t.Fatalf("GET %s?ca=true = %d", GenesisPath, recCA.Code)
	}
	var p0 Pending
	if err := json.Unmarshal(recCA.Body.Bytes(), &p0); err != nil || len(p0.Evidence) == 0 {
		t.Fatalf("slot 0 pending = %+v, %v", p0, err)
	}

	s.startWithEvidence(buildA)
	for slot := range 3 {
		s.waitServing(slot)
	}
	if len(s.node(0).State().GenesisEvidence) != 3 {
		t.Fatalf("GenesisEvidence len = %d, want 3", len(s.node(0).State().GenesisEvidence))
	}
}

// Genesis start must refuse invalid evidence: no verifier, zero CA slots, two
// CA slots, unaccepted build, tampered report data, or wrong slot.
func TestGenesisEvidenceVerificationFailures(t *testing.T) {
	makeGenesis := func(t *testing.T, s *set, caSlots map[int]bool, tamper func(slot int, ev []byte) []byte) cdschain.Entry {
		t.Helper()
		g := cdschain.Genesis{
			Endpoints:    endpoints(len(s.nodes)),
			OperatorKeys: s.opPEM,
			Accepted:     []cdschain.Build{{Measurements: buildA, Version: "v1.0.0"}},
		}
		for slot, n := range s.nodes {
			p, err := n.PendingGenesis(context.Background(), caSlots[slot])
			if err != nil || p == nil {
				t.Fatalf("slot %d pending: %v", slot, err)
			}
			ev := p.Evidence
			if tamper != nil {
				ev = tamper(slot, ev)
			}
			g.Members = append(g.Members, p.Member)
			g.Evidence = append(g.Evidence, cdschain.MemberEvidence{Slot: slot, Evidence: ev})
			if slot == 0 {
				g.CAKey = p.CAKey
			}
		}
		payload, _ := json.Marshal(g)
		return s.sign(cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})
	}

	t.Run("zero CA slots", func(t *testing.T) {
		s := newSet(t, 3)
		e := makeGenesis(t, s, map[int]bool{}, nil)
		if err := s.node(0).Start(Handoff{Entries: []cdschain.Entry{e}}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("zero CA slots: got %v, want ErrInvalid", err)
		}
	})

	t.Run("two CA slots", func(t *testing.T) {
		s := newSet(t, 3)
		// Slot 1 attests slot 0's CA key as well, so two slots bind the genesis CA key.
		caPub := s.node(0).cfg.Mesh.Current().CA.Key.Public()
		rd1, err := cdschain.GenesisMemberReportData("lane", 1, &s.node(1).member.PublicKey, caPub)
		if err != nil {
			t.Fatal(err)
		}
		e := makeGenesis(t, s, map[int]bool{0: true}, func(slot int, ev []byte) []byte {
			if slot == 1 {
				return fakeEvidence(measurementOf(buildA), rd1)
			}
			return ev
		})
		if err := s.node(0).Start(Handoff{Entries: []cdschain.Entry{e}}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("two CA slots: got %v, want ErrInvalid", err)
		}
	})

	t.Run("unaccepted build", func(t *testing.T) {
		s := newSet(t, 3, buildA, buildB, buildA)
		e := makeGenesis(t, s, map[int]bool{0: true}, nil)
		if err := s.node(0).Start(Handoff{Entries: []cdschain.Entry{e}}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unaccepted build in slot 1: got %v, want ErrInvalid", err)
		}
	})

	t.Run("wrong report data", func(t *testing.T) {
		s := newSet(t, 3)
		e := makeGenesis(t, s, map[int]bool{0: true}, func(slot int, ev []byte) []byte {
			if slot == 2 {
				return fakeEvidence(measurementOf(buildA), bytes.Repeat([]byte{0x42}, 48))
			}
			return ev
		})
		if err := s.node(0).Start(Handoff{Entries: []cdschain.Entry{e}}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("wrong report data in slot 2: got %v, want ErrInvalid", err)
		}
	})

	t.Run("no verifier configured", func(t *testing.T) {
		s := newSet(t, 3)
		e := makeGenesis(t, s, map[int]bool{0: true}, nil)
		s.node(0).cfg.VerifyEvidence = nil
		if err := s.node(0).Start(Handoff{Entries: []cdschain.Entry{e}}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("nil VerifyEvidence: got %v, want ErrInvalid", err)
		}
	})
}

// Handoff signature format matches the spec, joiners reject missing/bad/wrong-
// signer/head-mismatched signatures, and joiners do NOT re-verify aged genesis
// TEE collateral during later joins.
func TestSignedHandoffVerificationAndAgedCollateral(t *testing.T) {
	// Verify exact handoffSigData byte layout.
	head := cdschain.Head{V: cdschain.Version, Cluster: "lane", Seq: 7, Hash: cdschain.Hash{0xaa, 0xbb}}
	sealed := []byte("sealed-ca-key-bytes")
	got, err := handoffSigData("lane", head, sealed)
	if err != nil {
		t.Fatal(err)
	}
	keyHash := sha256.Sum256(sealed)
	var want []byte
	want = append(want, "c8s-cds-handoff-sig-v1\x00"...)
	want = append(want, 4)
	want = append(want, "lane"...)
	want = binary.BigEndian.AppendUint64(want, 7)
	want = append(want, head.Hash[:]...)
	want = append(want, keyHash[:]...)
	if !bytes.Equal(got, want) {
		t.Fatalf("handoffSigData = %x, want %x", got, want)
	}

	// Bootstrap a 3-replica set with genesis evidence.
	s := newSet(t, 3)
	s.startWithEvidence(buildA)
	for slot := range 3 {
		s.waitServing(slot)
	}
	for slot := range 2 {
		s.node(slot).cancel()
	}

	// Replace slot 2 with a fresh pending replica whose VerifyEvidence rejects
	// any aged genesis evidence bytes (simulating rotated/expired collateral
	// for aged genesis quotes) while verifying fresh giver evidence normally.
	agedGenesis := make([][]byte, 0, len(s.node(0).State().GenesisEvidence))
	for _, ev := range s.node(0).State().GenesisEvidence {
		agedGenesis = append(agedGenesis, ev.Evidence)
	}
	var verifyCalls atomic.Int32
	joiner := s.boot(2, buildA)
	s.mu.Lock()
	joiner.verifyEvidence = func(ctx context.Context, pins armtls.Pins, evidence, reportData []byte) error {
		verifyCalls.Add(1)
		for _, aged := range agedGenesis {
			if bytes.Equal(evidence, aged) {
				return errors.New("aged genesis collateral expired")
			}
		}
		return verifyFakeEvidence(ctx, pins, evidence, reportData)
	}
	s.mu.Unlock()

	// Build a valid handoff payload from giver (slot 0) after writing slot 2's
	// member entry, then test invalid handoff variants before the valid one.
	// Prevent r.round() inside writeMember from triggering an automatic handoff.
	giver := s.node(0)
	giver.mu.Lock()
	giver.handing[2] = true
	giver.mu.Unlock()
	if err := giver.writeMember(context.Background(), 2, joiner.memberPEM, giver.State().Accepted); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := giver.cfg.Mesh.Current().CA.PEM()
	if err != nil {
		t.Fatal(err)
	}
	sealedKey, err := sealToMember(joiner.memberPEM, "lane", keyPEM)
	clear(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	giver.mu.Lock()
	chain := append([]cdschain.Entry(nil), giver.chain...)
	curHead := giver.state.Head
	giver.mu.Unlock()

	validSig, err := signHandoff(giver.member, "lane", curHead, sealedKey)
	if err != nil {
		t.Fatal(err)
	}
	giverRD, err := cdschain.HandoffGiverReportData("lane", 0, &giver.member.PublicKey, []byte(validSig))
	if err != nil {
		t.Fatal(err)
	}
	validGiverEv := fakeEvidence(measurementOf(buildA), giverRD[:sha512.Size384])
	unacceptedBuildEv := fakeEvidence(measurementOf(buildB), giverRD[:sha512.Size384])
	wrongRDEv := fakeEvidence(measurementOf(buildA), bytes.Repeat([]byte{0x99}, sha512.Size384))
	opSig, err := signHandoff(s.operator, "lane", curHead, sealedKey)
	if err != nil {
		t.Fatal(err)
	}
	strangerSig, err := signHandoff(newKey(t), "lane", curHead, sealedKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongHead := curHead
	wrongHead.Seq++

	for name, h := range map[string]Handoff{
		"missing sig":             {Entries: chain, Head: &curHead, CACert: certPEM, CAKey: sealedKey, GiverSlot: 0, GiverEvidence: validGiverEv},
		"tampered sig":            {Entries: chain, Head: &curHead, CACert: certPEM, CAKey: sealedKey, Sig: "AAAA", GiverSlot: 0, GiverEvidence: validGiverEv},
		"operator-signed":         {Entries: chain, Head: &curHead, CACert: certPEM, CAKey: sealedKey, Sig: opSig, GiverSlot: 0, GiverEvidence: validGiverEv},
		"stranger-signed":         {Entries: chain, Head: &curHead, CACert: certPEM, CAKey: sealedKey, Sig: strangerSig, GiverSlot: 0, GiverEvidence: validGiverEv},
		"missing head":            {Entries: chain, CACert: certPEM, CAKey: sealedKey, Sig: validSig, GiverSlot: 0, GiverEvidence: validGiverEv},
		"mismatched head":         {Entries: chain, Head: &wrongHead, CACert: certPEM, CAKey: sealedKey, Sig: validSig, GiverSlot: 0, GiverEvidence: validGiverEv},
		"tampered sealed key":     {Entries: chain, Head: &curHead, CACert: certPEM, CAKey: append(bytes.Clone(sealedKey), 0), Sig: validSig, GiverSlot: 0, GiverEvidence: validGiverEv},
		"missing giver evidence":  {Entries: chain, Head: &curHead, CACert: certPEM, CAKey: sealedKey, Sig: validSig, GiverSlot: 0},
		"corrupt giver evidence":  {Entries: chain, Head: &curHead, CACert: certPEM, CAKey: sealedKey, Sig: validSig, GiverSlot: 0, GiverEvidence: []byte("{bad")},
		"wrong giver report data": {Entries: chain, Head: &curHead, CACert: certPEM, CAKey: sealedKey, Sig: validSig, GiverSlot: 0, GiverEvidence: wrongRDEv},
		"unaccepted giver build":  {Entries: chain, Head: &curHead, CACert: certPEM, CAKey: sealedKey, Sig: validSig, GiverSlot: 0, GiverEvidence: unacceptedBuildEv},
		"wrong giver slot":        {Entries: chain, Head: &curHead, CACert: certPEM, CAKey: sealedKey, Sig: validSig, GiverSlot: 1, GiverEvidence: validGiverEv},
		"out of range giver slot": {Entries: chain, Head: &curHead, CACert: certPEM, CAKey: sealedKey, Sig: validSig, GiverSlot: 99, GiverEvidence: validGiverEv},
	} {
		if err := joiner.Start(h); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}

	// Valid signed handoff with fresh giver evidence succeeds while aged
	// genesis collateral is NOT re-verified on join.
	verifyCalls.Store(0)
	if err := joiner.Start(Handoff{
		Entries:       chain,
		Head:          &curHead,
		CACert:        certPEM,
		CAKey:         sealedKey,
		Sig:           validSig,
		GiverSlot:     0,
		GiverEvidence: validGiverEv,
	}); err != nil {
		t.Fatalf("valid signed handoff with fresh giver evidence failed: %v", err)
	}
	if n := verifyCalls.Load(); n != 1 {
		t.Fatalf("joiner called VerifyEvidence %d times, want 1 (fresh giver evidence only)", n)
	}
	if !joiner.State().CAKey.Equal(joiner.cfg.Mesh.Current().CA.Key.Public()) {
		t.Fatal("joiner did not adopt the set's CA key")
	}
	// Verify detached signature directly against giver's public key as sanity check.
	msg, _ := handoffSigData("lane", curHead, sealedKey)
	if err := operatorauth.VerifyDetached([]*ecdsa.PublicKey{&giver.member.PublicKey}, msg, validSig); err != nil {
		t.Fatalf("VerifyDetached failed: %v", err)
	}
}

// End-to-end aged-collateral join via giver.handoff: a long-lived cluster with
// genesis evidence can still replace replicas after genesis collateral expires,
// because the joiner verifies only fresh giver TEE evidence against current
// accepted builds and never re-verifies aged genesis evidence.
func TestAgedCollateralJoinEndToEnd(t *testing.T) {
	s := newSet(t, 3)
	s.startWithEvidence(buildA)
	for slot := range 3 {
		s.waitServing(slot)
	}
	for slot := range 2 {
		s.node(slot).cancel()
	}

	agedGenesis := make([][]byte, 0, len(s.node(0).State().GenesisEvidence))
	for _, ev := range s.node(0).State().GenesisEvidence {
		agedGenesis = append(agedGenesis, ev.Evidence)
	}
	var verifyCalls atomic.Int32
	joiner := s.boot(2, buildA)
	s.mu.Lock()
	joiner.verifyEvidence = func(ctx context.Context, pins armtls.Pins, evidence, reportData []byte) error {
		verifyCalls.Add(1)
		for _, aged := range agedGenesis {
			if bytes.Equal(evidence, aged) {
				return errors.New("aged genesis collateral expired")
			}
		}
		return verifyFakeEvidence(ctx, pins, evidence, reportData)
	}
	s.mu.Unlock()

	s.node(0).handoff(context.Background(), 2)
	if st := joiner.State(); st == nil || st.Members[2] != joiner.memberPEM {
		t.Fatal("replacement joiner did not receive chain via handoff with aged collateral")
	}
	if n := verifyCalls.Load(); n != 1 {
		t.Fatalf("joiner called VerifyEvidence %d times, want 1 (fresh giver evidence only)", n)
	}
}

// Giver checks on every handoff attempt that the joiner is either listed in
// genesis for its slot or has a completed (majority-confirmed) member entry.
// An unconfirmed member entry from an earlier failed attempt must NOT let a
// subsequent attempt hand over the CA key.
func TestGiverRequiresGenesisOrCompletedMemberBeforeHandoff(t *testing.T) {
	s, joiner := givingSet(t)
	giver := s.node(0)
	// Prevent r.round() inside commit from spawning a background handoff.
	giver.mu.Lock()
	giver.handing[2] = true
	giver.mu.Unlock()

	// Take slot 1 down so slot 0 cannot confirm the member entry with a majority.
	s.fault(1, true, 0)

	// Attempt 1: writes member entry to store and adopts it locally, but fails
	// majority confirmation. Must NOT hand over the CA key.
	if err := giver.give(context.Background(), 2, giver.State()); err == nil {
		t.Fatal("attempt 1 succeeded without majority confirmation")
	}
	if joiner.State() != nil {
		t.Fatal("joiner received CA key on unconfirmed attempt 1")
	}
	// Confirm giver locally adopted the unconfirmed member entry.
	if giver.State().Members[2] != joiner.memberPEM || giver.State().MemberSeq[2] == 0 {
		t.Fatalf("giver did not adopt member entry: seq=%d", giver.State().MemberSeq[2])
	}

	// Attempt 2: slot 1 is still down. Even though giver.State().Members[2]
	// already equals joiner.memberPEM, the member entry is NOT completed, so
	// giver MUST still refuse to hand over the CA key.
	if err := giver.give(context.Background(), 2, giver.State()); err == nil {
		t.Fatal("attempt 2 handed over CA key with unconfirmed member entry")
	}
	if joiner.State() != nil {
		t.Fatal("joiner received CA key on unconfirmed attempt 2")
	}

	// Bring slot 1 back up: attempt 3 confirms the existing member entry with
	// slot 1 and completes the signed handoff.
	s.fault(1, false, 0)
	if err := giver.give(context.Background(), 2, giver.State()); err != nil {
		t.Fatalf("attempt 3 after majority restored failed: %v", err)
	}
	if st := joiner.State(); st == nil || st.Members[2] != joiner.memberPEM {
		t.Fatal("joiner did not adopt chain on attempt 3")
	}
}

// A malicious host with a compromised operator key cannot inject a forged CA
// key into a genuine pending replica via POST /ha/handoff: even with a valid
// handoff signature from forged M0_evil, the joiner rejects the handoff unless
// it carries fresh TEE giver_evidence verified against accepted builds.
func TestForgedHostHandoffWithoutGiverAttestationIsRejected(t *testing.T) {
	s := newSet(t, 3)
	// Genuine pending replicas at slots 1 and 2; malicious host forges M0_evil
	// and ca_key_evil and signs genesis with the compromised operator key.
	evilM0 := newKey(t)
	evilM0PEM, err := cdschain.PublicKeyPEM(&evilM0.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	evilCA := s.node(0).cfg.Mesh.Current().CA
	evilCAPEM, err := cdschain.PublicKeyPEM(evilCA.Key.Public())
	if err != nil {
		t.Fatal(err)
	}
	p1, err := s.node(1).PendingGenesis(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := s.node(2).PendingGenesis(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	g := cdschain.Genesis{
		Endpoints:    endpoints(3),
		Members:      []string{evilM0PEM, p1.Member, p2.Member},
		OperatorKeys: s.opPEM,
		CAKey:        evilCAPEM,
		Accepted:     []cdschain.Build{{Measurements: buildA, Version: "v1.0.0"}},
		Evidence: []cdschain.MemberEvidence{
			{Slot: 0, Evidence: []byte("forged-genesis-ev")},
			{Slot: 1, Evidence: p1.Evidence},
			{Slot: 2, Evidence: p2.Evidence},
		},
	}
	payload, _ := json.Marshal(g)
	forgedGenesis := s.sign(cdschain.Body{Cluster: "lane", Type: cdschain.TypeGenesis, Payload: payload})
	head := cdschain.Head{V: cdschain.Version, Cluster: "lane", Seq: 0, Hash: forgedGenesis.Hash()}

	certPEM, keyPEM, err := evilCA.PEM()
	if err != nil {
		t.Fatal(err)
	}
	sealedEvilCA, err := sealToMember(p1.Member, "lane", keyPEM)
	clear(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	evilSig, err := signHandoff(evilM0, "lane", head, sealedEvilCA)
	if err != nil {
		t.Fatal(err)
	}

	// POST /ha/handoff to genuine slot 1 with valid evilSig but no genuine TEE
	// giver_evidence must be rejected with 422 and leave slot 1 pending.
	for name, giverEv := range map[string][]byte{
		"no giver evidence":     nil,
		"unattested host quote": fakeEvidence("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", make([]byte, sha512.Size384)),
	} {
		body, _ := json.Marshal(Handoff{
			Entries:       []cdschain.Entry{forgedGenesis},
			Head:          &head,
			CACert:        certPEM,
			CAKey:         sealedEvilCA,
			Sig:           evilSig,
			GiverSlot:     0,
			GiverEvidence: giverEv,
		})
		rec := httptest.NewRecorder()
		s.node(1).handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, HandoffPath, bytes.NewReader(body)))
		if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: POST %s = %d, want 422", name, HandoffPath, rec.Code)
		}
		if s.node(1).State() != nil {
			t.Fatalf("%s: genuine replica adopted forged CA key", name)
		}
	}
}
