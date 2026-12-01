package collateral

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/pcs"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sitecollateral"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/testutil/sitetest"
)

// openSiteSnapshot serves one object per name as a signed site snapshot and reads it back.
func openSiteSnapshot(t *testing.T, objects map[string]http.Header) *sitecollateral.Snapshot {
	t.Helper()
	snapshot, err := sitecollateral.Open(t.Context(), serveObjects(t, objects).Profile)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

// serveObjects serves one object per name, with the body "body of <name>", as a signed site snapshot.
func serveObjects(t *testing.T, objects map[string]http.Header) *sitetest.Served {
	t.Helper()
	var responses []sitecollateral.Response
	for name, header := range objects {
		responses = append(responses, sitecollateral.Response{
			Name:   name,
			Header: header,
			Body:   []byte("body of " + name),
		})
	}
	return sitetest.Serve(t, sitetest.Site{
		Target:    "inventory",
		Time:      time.Now(),
		Responses: responses,
	})
}

func withIssuerChain(header string) http.Header {
	return http.Header{header: {"issuer%20chain"}}
}

// TestSelectedTDXPrintsTheSelectionOrExitsUnavailable runs the helper as the measured verifier does.
func TestSelectedTDXPrintsTheSelectionOrExitsUnavailable(t *testing.T) {
	site := serveObjects(t, map[string]http.Header{
		pcs.TcbInfoURL("00a06d080000"): withIssuerChain(pcs.TcbInfoIssuerChainPhrase),
		pcs.QeIdentityURL():            withIssuerChain(pcs.SgxQeIdentityIssuerChainPhrase),
		pcs.PckCrlURL("platform"):      withIssuerChain(pcs.SgxPckCrlIssuerChainPhrase),
		rootCRLURL:                     nil,
	})
	run := func() ([]byte, error) {
		var out bytes.Buffer
		cmd := selectedTDX()
		cmd.SilenceUsage = true // as the c8s root command sets it
		cmd.SetOut(&out)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{site.Profile})
		err := cmd.ExecuteContext(t.Context())
		return out.Bytes(), err
	}

	printed, err := run()
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(printed, &fields); err != nil {
		t.Fatal(err)
	}
	want := []string{"expires_at", "generation", "objects", "sha256", "time"}
	if got := slices.Sorted(maps.Keys(fields)); !slices.Equal(got, want) {
		t.Fatalf("printed fields %v, want %v", got, want)
	}

	site.Server.Close()
	printed, err = run()
	var status *cmdsutil.ExitStatusError
	if !errors.As(err, &status) || status.Status != 3 {
		t.Fatalf("an unreachable site: %v, want exit status 3", err)
	}
	if len(printed) != 0 {
		t.Fatalf("printed %q without a selection", printed)
	}
}

func TestIntelObjects(t *testing.T) {
	tcbInfo := pcs.TcbInfoURL("00a06d080000")
	otherTCBInfo := pcs.TcbInfoURL("b0c06f000000")
	qeIdentity := pcs.QeIdentityURL()
	pckCRL := pcs.PckCrlURL("platform")

	t.Run("four responses in URL order with decoded issuer chains", func(t *testing.T) {
		selection, err := intelObjects(openSiteSnapshot(t, map[string]http.Header{
			tcbInfo:    withIssuerChain(pcs.TcbInfoIssuerChainPhrase),
			qeIdentity: withIssuerChain(pcs.SgxQeIdentityIssuerChainPhrase),
			pckCRL:     withIssuerChain(pcs.SgxPckCrlIssuerChainPhrase),
			rootCRLURL: nil,
		}))
		if err != nil {
			t.Fatal(err)
		}
		sorted := slices.IsSortedFunc(selection.Objects, func(a, b selectedObject) int {
			return strings.Compare(a.URL, b.URL)
		})
		if len(selection.Objects) != sitecollateral.IntelObjectCount || !sorted {
			t.Fatalf("got %d objects, sorted=%t", len(selection.Objects), sorted)
		}
		for _, object := range selection.Objects {
			wantChain := "issuer chain"
			if object.URL == rootCRLURL {
				wantChain = ""
			}
			if object.IssuerChain != wantChain || string(object.Body) != "body of "+object.URL {
				t.Errorf("%s: issuer chain %q, body %q", object.URL, object.IssuerChain, object.Body)
			}
		}
	})

	t.Run("two responses for one Intel object", func(t *testing.T) {
		_, err := intelObjects(openSiteSnapshot(t, map[string]http.Header{
			tcbInfo:      withIssuerChain(pcs.TcbInfoIssuerChainPhrase),
			otherTCBInfo: withIssuerChain(pcs.TcbInfoIssuerChainPhrase),
			qeIdentity:   withIssuerChain(pcs.SgxQeIdentityIssuerChainPhrase),
			pckCRL:       withIssuerChain(pcs.SgxPckCrlIssuerChainPhrase),
		}))
		if err == nil || !strings.Contains(err.Error(), "multiple responses") {
			t.Fatalf("got %v, want multiple responses", err)
		}
	})

	t.Run("a response without its issuer chain", func(t *testing.T) {
		_, err := intelObjects(openSiteSnapshot(t, map[string]http.Header{
			tcbInfo:    nil,
			qeIdentity: withIssuerChain(pcs.SgxQeIdentityIssuerChainPhrase),
			pckCRL:     withIssuerChain(pcs.SgxPckCrlIssuerChainPhrase),
			rootCRLURL: nil,
		}))
		if err == nil || !strings.Contains(err.Error(), "requires one") {
			t.Fatalf("got %v, want requires one", err)
		}
	})
}
