package taha

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// appendFixture is a serving version 2 fixture with the heads of its genesis and founding roster.
type appendFixture struct {
	v2Fixture
	genesis cdschain.PublicHead
	roster  cdschain.PrivateHead
}

func foundedV2(t *testing.T, store Store, edits ...func(*Config)) appendFixture {
	f := newV2Fixture(t, store, edits...)
	req := f.valid()
	if code := f.postFounding(req); code != http.StatusNoContent {
		t.Fatalf("genesis answered %d", code)
	}
	waitUntil(t, "the replica to serve", f.serving)
	return appendFixture{
		v2Fixture: f,
		genesis:   publicHeadOf(0, req.Public),
		roster:    cdschain.PrivateHead{Hash: req.Private[0].Hash(cdschain.Private)},
	}
}

func publicHeadOf(seq uint64, e cdschain.Envelope) cdschain.PublicHead {
	return cdschain.PublicHead{
		Seq:  seq,
		Hash: e.Hash(cdschain.Public),
	}
}

func (f appendFixture) publicAfter(prev cdschain.PublicHead, kind string, payload any) cdschain.Envelope {
	return f.sign(cdschain.Public, f.operator, object{
		"v":       2,
		"cluster": "lane",
		"seq":     prev.Seq + 1,
		"prev":    prev.Hash.String(),
		"type":    kind,
		"payload": payload,
	})
}

// privateAfter signs, with signer, a private entry of kind after prev that cites tip.
func (f appendFixture) privateAfter(signer *ecdsa.PrivateKey, prev cdschain.PrivateHead, tip cdschain.PublicHead, kind string, payload any) cdschain.Envelope {
	return f.sign(cdschain.Private, signer, object{
		"v":       2,
		"cluster": "lane",
		"genesis": f.genesis.Hash.String(),
		"public_head": object{
			"seq":  tip.Seq,
			"hash": tip.Hash.String(),
		},
		"seq":     prev.Seq + 1,
		"prev":    prev.Hash.String(),
		"type":    kind,
		"payload": payload,
	})
}

func (f appendFixture) post(path string, entry any) *httptest.ResponseRecorder {
	return serve(f.r.Handler(nil), http.MethodPost, path, entry)
}

// outsider is f with an operator key that the chain does not hold.
func (f appendFixture) outsider(t *testing.T) appendFixture {
	f.operator = newKey(t)
	return f
}

func memberOf(slot int, memberPEM string) object {
	return object{
		"slot":       slot,
		"pubkey_pem": memberPEM,
	}
}

func routesOf(revision int) object {
	return object{
		"schema":          "c8s.routes/v2",
		"revision":        revision,
		"not_before":      "2027-01-01T00:00:00Z",
		"max_age_seconds": 300,
		"front_door": object{
			"hostnames": []any{"app.example.com"},
		},
		"routes": []any{},
	}
}

func TestV2AppendsEntriesUntilItsSlotIsGivenAway(t *testing.T) {
	store := &swapOrderStore{Memory: NewMemory()}
	f := foundedV2(t, store)
	routes := f.publicAfter(f.genesis, "routes", routesOf(2))
	rec, head := f.post(EntriesPath, routes), mustJSON(storeHead("lane", 1, routes.Hash(cdschain.Public)))
	if rec.Code != http.StatusOK || !bytes.Equal(bytes.TrimSpace(rec.Body.Bytes()), head) {
		t.Fatalf("a routes entry answered %d or another head", rec.Code)
	}
	tip := publicHeadOf(1, routes)
	member := f.privateAfter(f.r.member, f.roster, tip, "member", memberOf(0, f.r.memberPEM))
	if code := f.post(PrivateEntriesPath, member).Code; code != http.StatusNoContent {
		t.Fatalf("a member entry that keeps the replica's key answered %d", code)
	}
	if f.post(EntriesPath, routes).Code != http.StatusOK || f.post(PrivateEntriesPath, member).Code != http.StatusNoContent {
		t.Fatal("a resubmitted entry was refused")
	}
	if code := f.post(EntriesPath, f.publicAfter(f.genesis, "routes", routesOf(2))).Code; code != http.StatusConflict {
		t.Fatalf("the held routes body under a new signature answered %d", code)
	}
	page, _ := f.chainPageFrom("0")
	if len(page.Entries) != 2 || !page.Entries[1].Equal(routes) {
		t.Fatal("the chain page is not the two public entries")
	}
	public, _ := store.GetHead(context.Background())
	private, _ := store.GetPrivateHead(context.Background())
	if !bytes.Equal(public, head) || !bytes.Equal(private, mustJSON(storeHead("lane", 1, member.Hash(cdschain.Private)))) {
		t.Fatal("the store does not hold both appended heads")
	}
	afterMember := cdschain.PrivateHead{
		Seq:  1,
		Hash: member.Hash(cdschain.Private),
	}
	revocation := f.privateAfter(f.operator, afterMember, tip, "member", memberOf(0, pemOf(&newKey(t).PublicKey)))
	if code := f.post(PrivateEntriesPath, revocation).Code; code != http.StatusNoContent || f.r.Status().Serving != errCannotServe.Error() {
		t.Fatalf("a member entry giving the replica's slot to another key answered %d, or the replica still serves", code)
	}
	outsider := f.outsider(t)
	for path, entry := range map[string]cdschain.Envelope{
		EntriesPath:        outsider.publicAfter(tip, "routes", routesOf(3)),
		PrivateEntriesPath: outsider.privateAfter(outsider.operator, afterMember, tip, "member", memberOf(0, f.r.memberPEM)),
	} {
		if body := f.post(path, entry).Body.String(); body != errCannotServe.Error()+"\n" {
			t.Fatalf("%s: a replica that gave its slot away did not refuse before it checked the entry", path)
		}
	}
}

func TestV2AppendRefusals(t *testing.T) {
	refusal := errors.New("a second writer")
	f := foundedV2(t, NewMemory(), func(c *Config) {
		c.Writers = func(keys []*ecdsa.PublicKey) error {
			if len(keys) > 1 {
				return refusal
			}
			return nil
		}
	})
	routes := f.publicAfter(f.genesis, "routes", routesOf(2))
	f.post(EntriesPath, routes)
	tip := publicHeadOf(1, routes)
	privateOnPublic := f.privateAfter(f.operator, f.roster, tip, "member", memberOf(0, f.r.memberPEM))
	_, notPublic := privateOnPublic.VerifySignature(cdschain.Public, []*ecdsa.PublicKey{&f.operator.PublicKey})
	infra := object{
		"schema":     "c8s.infra/v1",
		"cluster_id": "lane",
		"ta_genesis": f.genesis.Hash.String(),
		"revision":   1,
		"router":     object{},
		"ta":         object{},
	}
	secret := object{
		"path":          "db/password",
		"sealed_sha256": cdschain.Hash{2}.String(),
	}
	for _, tc := range []struct {
		name  string
		path  string
		entry any
		code  int
		want  error
	}{
		{
			name:  "a private entry on the public path",
			path:  EntriesPath,
			entry: privateOnPublic,
			code:  http.StatusUnprocessableEntity,
			want:  fmt.Errorf("%w: %w", ErrInvalid, notPublic),
		},
		{
			name:  "a public entry after another head",
			path:  EntriesPath,
			entry: f.publicAfter(publicHeadOf(2, routes), "routes", routesOf(3)),
			code:  http.StatusConflict,
			want:  errNotNextPublic,
		},
		{
			name:  "routes at the held revision",
			path:  EntriesPath,
			entry: f.publicAfter(tip, "routes", routesOf(2)),
			code:  http.StatusUnprocessableEntity,
			want:  fmt.Errorf("%w: %w", ErrInvalid, cdschain.ErrRoutesRevision),
		},
		{
			name:  "operator keys the writers refuse",
			path:  EntriesPath,
			entry: f.publicAfter(tip, "operator_keys", object{"keys": []any{pemOf(&f.operator.PublicKey), pemOf(&newKey(t).PublicKey)}}),
			code:  http.StatusUnprocessableEntity,
			want:  fmt.Errorf("%w: %w", ErrInvalid, refusal),
		},
		{
			name:  "a public entry on the private path",
			path:  PrivateEntriesPath,
			entry: f.publicAfter(tip, "routes", routesOf(3)),
			code:  http.StatusUnprocessableEntity,
			want:  errPrivateRefused,
		},
		{
			name:  "a member entry citing a public head before the tip",
			path:  PrivateEntriesPath,
			entry: f.privateAfter(f.operator, f.roster, f.genesis, "member", memberOf(0, f.r.memberPEM)),
			code:  http.StatusUnprocessableEntity,
			want:  errPrivateRefused,
		},
		{
			name:  "a secret entry",
			path:  PrivateEntriesPath,
			entry: f.privateAfter(f.operator, f.roster, tip, "secret", secret),
			code:  http.StatusUnprocessableEntity,
			want:  errPrivateRefused,
		},
		{
			name:  "an infra entry",
			path:  PrivateEntriesPath,
			entry: f.privateAfter(f.operator, f.roster, tip, "infra", infra),
			code:  http.StatusUnprocessableEntity,
			want:  errPrivateRefused,
		},
	} {
		if rec := f.post(tc.path, tc.entry); rec.Code != tc.code || rec.Body.String() != tc.want.Error()+"\n" {
			t.Fatalf("%s: answered %d or another text", tc.name, rec.Code)
		}
	}
	newer := f.publicAfter(tip, "routes", routesOf(3))
	if f.post(EntriesPath, newer).Code != http.StatusOK {
		t.Fatal("a refused public entry moved the public head")
	}
	if rec := f.post(EntriesPath, routes); !bytes.Equal(bytes.TrimSpace(rec.Body.Bytes()), mustJSON(storeHead("lane", 1, routes.Hash(cdschain.Public)))) {
		t.Fatal("a resubmitted entry below the tip did not answer its own head")
	}
	if f.post(PrivateEntriesPath, f.privateAfter(f.r.member, f.roster, publicHeadOf(2, newer), "member", memberOf(0, f.r.memberPEM))).Code != http.StatusNoContent {
		t.Fatal("a refused private entry moved the private head")
	}
	v1Entry := cdschain.Entry{}
	if code := f.post(EntriesPath, v1Entry).Code; code != http.StatusBadRequest {
		t.Fatalf("a version 1 entry answered %d", code)
	}
	v1Replica := newSet(t, 1).node(0).handler
	if serve(v1Replica, http.MethodPost, EntriesPath, newer).Code != http.StatusBadRequest || serve(v1Replica, http.MethodPost, PrivateEntriesPath, newer).Code != http.StatusNotFound {
		t.Fatal("a version 1 replica took a version 2 entry")
	}
}
