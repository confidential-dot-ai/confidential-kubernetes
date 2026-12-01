package collateral

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"time"

	"github.com/google/go-tdx-guest/pcs"
	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/cmds/cmdsutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sitecollateral"
)

type selectedObject struct {
	URL         string `json:"url"`
	Body        []byte `json:"body"`
	IssuerChain string `json:"issuer_chain,omitempty"`
}

type intelSelection struct {
	sitecollateral.Selection
	Time      time.Time        `json:"time"`
	ExpiresAt time.Time        `json:"expires_at"`
	Objects   []selectedObject `json:"objects"`
}

func selectedTDX() *cobra.Command {
	return &cobra.Command{
		Use:   "selected-tdx PROFILE",
		Short: "Read the selected Intel objects and current site time for the measured verifier",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := sitecollateral.Open(cmd.Context(), args[0])
			if errors.Is(err, sitecollateral.ErrUnavailable) {
				return &cmdsutil.ExitStatusError{
					Status: 3,
					Err:    err,
				}
			}
			if err != nil {
				return err
			}
			selection, err := intelObjects(s)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(selection)
		},
	}
}

var tcbInfoURL = regexp.MustCompile("^" + regexp.QuoteMeta(pcs.TcbInfoURL("")) + "[0-9a-f]{12}$")

const rootCRLURL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"

func intelObjects(s *sitecollateral.Snapshot) (intelSelection, error) {
	result := intelSelection{
		Selection: s.Selection,
		Time:      s.Time.UTC(),
		ExpiresAt: s.Manifest.ExpiresAt.UTC(),
	}
	seen := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(s.Manifest.Objects)) {
		u, err := url.Parse(name)
		if err != nil {
			return result, err
		}
		if u.Scheme == "" {
			continue
		}
		header, ok := issuerChainHeader(name)
		if !ok {
			return result, fmt.Errorf("unexpected Intel selector %q", name)
		}
		if seen[header] {
			return result, fmt.Errorf("multiple responses for the same Intel object: %s", name)
		}
		seen[header] = true
		object, err := selectedObjectOf(s, name, header)
		if err != nil {
			return result, err
		}
		result.Objects = append(result.Objects, object)
	}
	if len(result.Objects) != sitecollateral.IntelObjectCount {
		return result, fmt.Errorf("expected all four Intel objects, got %d", len(result.Objects))
	}
	return result, nil
}

// issuerChainHeader names the header that carries the issuer chain of an Intel
// URL. The root CRL has none. Any other URL is not an Intel object.
func issuerChainHeader(name string) (string, bool) {
	switch {
	case tcbInfoURL.MatchString(name):
		return pcs.TcbInfoIssuerChainPhrase, true
	case name == pcs.QeIdentityURL():
		return pcs.SgxQeIdentityIssuerChainPhrase, true
	case name == pcs.PckCrlURL("platform") || name == pcs.PckCrlURL("processor"):
		return pcs.SgxPckCrlIssuerChainPhrase, true
	case name == rootCRLURL:
		return "", true
	}
	return "", false
}

// selectedObjectOf returns the response for name with its issuer chain decoded
// from header, when the object has one.
func selectedObjectOf(s *sitecollateral.Snapshot, name, header string) (selectedObject, error) {
	headers, body, err := s.Get(name)
	if err != nil {
		return selectedObject{}, err
	}
	object := selectedObject{
		URL:  name,
		Body: body,
	}
	if header == "" {
		return object, nil
	}
	values := http.Header(headers).Values(header)
	if len(values) != 1 || values[0] == "" {
		return selectedObject{}, fmt.Errorf("%s requires one %s", name, header)
	}
	object.IssuerChain, err = url.QueryUnescape(values[0])
	if err != nil {
		return selectedObject{}, fmt.Errorf("%s issuer chain: %w", name, err)
	}
	return object, nil
}
