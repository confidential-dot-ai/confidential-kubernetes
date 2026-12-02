package collateral

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-tdx-guest/pcs"
	"github.com/google/go-tdx-guest/verify/trust"
	"github.com/spf13/cobra"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/sitecollateral"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/certutil"
)

func NewCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "collateral",
		Short: "Prepare and check site collateral against an enrolled TDX quote",
	}
	root.AddCommand(
		prepareGeneration(),
		checkGeneration(),
		prepareIntel(),
		checkIntel(),
		selectedTDX(),
	)
	return root
}

func prepareIntel() *cobra.Command {
	return &cobra.Command{
		Use:   "prepare-intel RAW-QUOTE TARGET GENERATION NEW-DIRECTORY",
		Short: "Collect and validate Intel responses on a connected, time-synchronized workstation",
		Args:  cobra.ExactArgs(4),
		RunE: func(cmd *cobra.Command, args []string) error {
			quote, target, out := args[0], args[1], args[3]
			generation, ok := positiveGeneration(args[2])
			if !ok || target == "" {
				return errors.New("supply an inventory ID and positive generation")
			}
			return prepare(cmd.Context(), quote, target, generation, out, cmd.OutOrStdout())
		},
	}
}

func positiveGeneration(text string) (uint64, bool) {
	generation, err := strconv.ParseUint(text, 10, 64)
	return generation, err == nil && generation != 0
}

func checkIntel() *cobra.Command {
	return &cobra.Command{
		Use:   "check-intel RAW-QUOTE PROFILE MANIFEST SIGNATURE OBJECT-DIRECTORY",
		Short: "Verify a signed Intel snapshot and its objects at the site time read from standard input",
		Args:  cobra.ExactArgs(5),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := siteTime(cmd.InOrStdin())
			if err != nil {
				return err
			}
			manifest, err := signedManifest(args[1], args[2], args[3], at)
			if err != nil {
				return err
			}
			return check(cmd.Context(), args[0], manifest, args[4], at, cmd.OutOrStdout())
		},
	}
}

// siteTime reads the authenticated site UTC the caller supplies on standard input.
func siteTime(stdin io.Reader) (time.Time, error) {
	stamp, err := io.ReadAll(io.LimitReader(stdin, 128))
	if err != nil {
		return time.Time{}, err
	}
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(stamp)))
	if err != nil || at.IsZero() {
		return time.Time{}, errors.New("supply authenticated site UTC on standard input")
	}
	return at, nil
}

// signedManifest authenticates a manifest under the profile's media key and target.
func signedManifest(
	profilePath string,
	manifestPath string,
	signaturePath string,
	at time.Time,
) (*sitecollateral.Manifest, error) {
	profile, err := sitecollateral.ReadProfile(profilePath)
	if err != nil {
		return nil, err
	}
	key, err := sitecollateral.MediaKey([]byte(profile.MediaPublicKey))
	if err != nil {
		return nil, err
	}
	raw, err := readManifestFile(manifestPath)
	if err != nil {
		return nil, err
	}
	sig, err := os.ReadFile(signaturePath)
	if err != nil {
		return nil, err
	}
	return sitecollateral.Authenticate(raw, sig, key, profile.Target, at)
}

// intelResponses answers the quote verifier from the responses of one target.
type intelResponses struct {
	responses []sitecollateral.Response
	// issuerDeadline is the earliest expiry among the issuer certificates.
	issuerDeadline time.Time
}

func (r *intelResponses) Get(name string) (map[string][]string, []byte, error) {
	for _, response := range r.responses {
		if response.Name == name {
			return response.Header, response.Body, nil
		}
	}
	return nil, nil, fmt.Errorf("candidate lacks Intel object %s", name)
}

// deadline verifies the enrolled quote through getter at the given time and
// returns the earliest expiry of the responses, their issuers and the quote's
// PCK chain.
func (r *intelResponses) deadline(
	ctx context.Context,
	quotePath string,
	getter trust.HTTPSGetter,
	at time.Time,
) (time.Time, error) {
	quote, err := os.ReadFile(quotePath)
	if err != nil {
		return time.Time{}, err
	}
	end, err := localverify.IntelMediaDeadline(ctx, quote, getter, at)
	if err != nil {
		return time.Time{}, err
	}
	if len(r.responses) != sitecollateral.IntelObjectCount {
		return time.Time{}, errors.New("expected exactly the four Intel objects required by this target")
	}
	if !r.issuerDeadline.IsZero() && r.issuerDeadline.Before(end) {
		end = r.issuerDeadline
	}
	return end.UTC(), nil
}

func (r *intelResponses) recordFetched(address string, header http.Header, body []byte) error {
	return r.record(sitecollateral.Response{
		Name:   address,
		Header: header,
		Body:   body,
	})
}

// record keeps response, replacing an earlier response of the same name.
func (r *intelResponses) record(response sitecollateral.Response) error {
	if err := r.readIssuerChains(response); err != nil {
		return err
	}
	r.replaceOrAppend(response)
	return nil
}

// readIssuerChains checks the issuer chains of response and keeps the earliest issuer expiry.
func (r *intelResponses) readIssuerChains(response sitecollateral.Response) error {
	for header, values := range response.Header {
		if !isIssuerChainHeader(header) || len(values) != 1 {
			return fmt.Errorf("unexpected header %q in %s", header, response.Name)
		}
		issuers, err := issuerChain(values[0])
		if err != nil {
			return fmt.Errorf("%s issuer: %w", response.Name, err)
		}
		for _, issuer := range issuers {
			if r.issuerDeadline.IsZero() || issuer.NotAfter.Before(r.issuerDeadline) {
				r.issuerDeadline = issuer.NotAfter
			}
		}
	}
	return nil
}

func (r *intelResponses) replaceOrAppend(response sitecollateral.Response) {
	for i := range r.responses {
		if r.responses[i].Name == response.Name {
			r.responses[i] = response
			return
		}
	}
	r.responses = append(r.responses, response)
}

func isIssuerChainHeader(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), "-issuer-chain")
}

// issuerChain decodes the percent-encoded PEM chain Intel sends in a header.
func issuerChain(header string) ([]*x509.Certificate, error) {
	chain, err := url.QueryUnescape(header)
	if err != nil {
		return nil, err
	}
	return certutil.ParsePEMCertificates([]byte(chain))
}

// manifest names every response by its digest for the media signer.
func (r *intelResponses) manifest(target string, generation uint64, expiresAt time.Time) sitecollateral.Manifest {
	objects := make(map[string]sitecollateral.Object, len(r.responses))
	for _, response := range r.responses {
		objects[response.Name] = sitecollateral.Object{
			SHA256: sitecollateral.Digest(response.Body),
			Header: response.Header,
		}
	}
	return sitecollateral.Manifest{
		Generation: generation,
		Target:     target,
		ExpiresAt:  expiresAt,
		Objects:    objects,
	}
}

// capture fetches Intel responses and records each one it returns.
type capture struct {
	ctx    context.Context
	client *http.Client
	record func(address string, header http.Header, body []byte) error
}

func (c *capture) Get(name string) (map[string][]string, []byte, error) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, name, nil)
	if err != nil {
		return nil, nil, err
	}
	if !isIntelCollateralURL(req.URL) {
		return nil, nil, fmt.Errorf("unexpected Intel object origin %s", req.URL.Host)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("fetch Intel object %s: %s", name, resp.Status)
	}
	body, err := readObject(resp.Body)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch Intel object %s: %w", name, err)
	}
	header := issuerChainHeaders(resp.Header)
	if err := c.record(name, header, body); err != nil {
		return nil, nil, err
	}
	return header, body, nil
}

func isIntelCollateralURL(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil {
		return false
	}
	return u.Host == "api.trustedservices.intel.com" || u.Host == "certificates.trustedservices.intel.com"
}

// issuerChainHeaders keeps the headers the quote verifier reads.
func issuerChainHeaders(all http.Header) http.Header {
	kept := make(http.Header)
	for _, name := range []string{
		pcs.SgxQeIdentityIssuerChainPhrase,
		pcs.SgxPckCrlIssuerChainPhrase,
		pcs.TcbInfoIssuerChainPhrase,
	} {
		if values := all.Values(name); len(values) > 0 {
			kept[name] = values
		}
	}
	return kept
}

func intelClient() *http.Client {
	dialer := &net.Dialer{
		Timeout: 4 * time.Second,
	}
	transport := &http.Transport{
		DialContext: dialer.DialContext,
	}
	return &http.Client{
		Timeout:       15 * time.Second,
		Transport:     transport,
		CheckRedirect: sitecollateral.RefuseRedirect,
	}
}

func readObject(r io.Reader) ([]byte, error) {
	b, err := readutil.ReadAll(r, sitecollateral.MaxObjectBytes)
	if errors.Is(err, readutil.ErrTooLarge) {
		return nil, fmt.Errorf("object exceeds %d bytes", sitecollateral.MaxObjectBytes)
	}
	return b, err
}

func prepare(
	ctx context.Context,
	quote string,
	target string,
	generation uint64,
	out string,
	w io.Writer,
) error {
	var responses intelResponses
	client := intelClient()
	defer client.CloseIdleConnections()
	fetch := &capture{
		ctx:    ctx,
		client: client,
		record: responses.recordFetched,
	}
	end, err := responses.deadline(ctx, quote, fetch, time.Now())
	if err != nil {
		return err
	}
	if err := responses.write(out, responses.manifest(target, generation, end)); err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, end.Format(time.RFC3339Nano))
	return err
}

// write creates the candidate directory with manifest.json and one file per
// response under objects, named by its digest.
func (r *intelResponses) write(out string, manifest sitecollateral.Manifest) error {
	if err := os.Mkdir(out, 0700); err != nil {
		return err
	}
	objects := filepath.Join(out, "objects")
	if err := os.Mkdir(objects, 0700); err != nil {
		return err
	}
	for _, response := range r.responses {
		if err := os.WriteFile(filepath.Join(objects, sitecollateral.Digest(response.Body)), response.Body, 0600); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "manifest.json"), raw, 0600)
}

// readManifestFile reads a manifest no larger than a site client accepts.
func readManifestFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) > sitecollateral.MaxManifestBytes {
		return nil, fmt.Errorf("manifest exceeds %d bytes", sitecollateral.MaxManifestBytes)
	}
	return raw, nil
}

func check(
	ctx context.Context,
	quote string,
	m *sitecollateral.Manifest,
	dir string,
	at time.Time,
	w io.Writer,
) error {
	responses, err := loadResponses(dir, m)
	if err != nil {
		return err
	}
	end, err := responses.deadline(ctx, quote, responses, at)
	if err != nil {
		return err
	}
	unexpired := at.Before(m.ExpiresAt)
	withinIntelValidity := !m.ExpiresAt.After(end)
	if !unexpired || !withinIntelValidity {
		return fmt.Errorf("snapshot expiry %s outside Intel validity (ends %s)", m.ExpiresAt, end)
	}
	_, err = fmt.Fprintln(w, m.ExpiresAt.UTC().Format(time.RFC3339Nano))
	return err
}

// loadResponses reads the objects m names from dir and checks their digests.
func loadResponses(dir string, m *sitecollateral.Manifest) (*intelResponses, error) {
	if len(m.Objects) != sitecollateral.IntelObjectCount {
		return nil, errors.New("expected exactly four Intel objects in Intel-only media")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var responses intelResponses
	for name, obj := range m.Objects {
		if !sitecollateral.IsDigest(obj.SHA256) {
			return nil, fmt.Errorf("invalid digest for %s", name)
		}
		body, err := readObjectFile(root, obj.SHA256)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		response := sitecollateral.Response{
			Name:   name,
			Header: obj.Header,
			Body:   body,
		}
		if sitecollateral.Digest(response.Body) != obj.SHA256 {
			return nil, fmt.Errorf("invalid content digest for %s", name)
		}
		if err := responses.record(response); err != nil {
			return nil, err
		}
	}
	return &responses, nil
}

func readObjectFile(root *os.Root, name string) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readObject(f)
}
