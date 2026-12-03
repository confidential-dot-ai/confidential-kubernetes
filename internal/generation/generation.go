// Package generation reads and writes a generation file: the vendor objects
// an offline cluster verifies evidence with, and the time they were prepared.
package generation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/google/go-tdx-guest/pcs"
	sigsjson "sigs.k8s.io/json"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
)

const MaxBytes = 1 << 20

// Generation is one set of vendor objects. Every verdict that uses it is
// judged at PreparedAt.
type Generation struct {
	PreparedAt time.Time `json:"prepared_at"`
	// SNPMinTCB holds one entry per processor family of the AMD chips enrolled.
	SNPMinTCB map[string]MinTCB `json:"snp_min_tcb,omitempty"`
	Objects   []Object          `json:"objects"`
}

// Object is one vendor answer, byte for byte, under the URL it was fetched from.
type Object struct {
	URL  string `json:"url"`
	Body Body   `json:"body"`
	// IssuerChain is the PEM chain Intel sends beside the answer.
	IssuerChain string `json:"issuer_chain,omitempty"`
}

// Body is a vendor answer's bytes, written as a padded standard base64 string.
type Body []byte

// UnmarshalJSON leaves a null body empty, for validate to refuse.
func (b *Body) UnmarshalJSON(data []byte) error {
	if string(data) != "null" && !strings.HasPrefix(string(data), `"`) {
		return errors.New("body must be a base64 string")
	}
	return json.Unmarshal(data, (*[]byte)(b))
}

// Parse strictly decodes a generation file. It authenticates
// nothing: a verifier checks every object against its vendor's trust root.
func Parse(file []byte) (*Generation, error) {
	if len(file) > MaxBytes {
		return nil, fmt.Errorf("generation is %d bytes, over the %d one may be", len(file), MaxBytes)
	}
	if err := strictjson.Validate(file); err != nil {
		return nil, fmt.Errorf("decode generation: %w", err)
	}
	var parsed Generation
	unknownOrMiscasedFields, err := sigsjson.UnmarshalStrict(file, &parsed)
	if err := errors.Join(append(unknownOrMiscasedFields, err)...); err != nil {
		return nil, fmt.Errorf("decode generation: %w", err)
	}
	if err := parsed.validate(); err != nil {
		return nil, fmt.Errorf("generation: %w", err)
	}
	return &parsed, nil
}

func (g *Generation) validate() error {
	if g.PreparedAt.IsZero() {
		return errors.New("prepared_at is required")
	}
	held := map[string]bool{}
	heldOfKind := map[objectKind]int{}
	for _, object := range g.Objects {
		if err := object.validate(); err != nil {
			return err
		}
		if held[object.URL] {
			return fmt.Errorf("object %s is listed twice", object.URL)
		}
		held[object.URL] = true
		heldOfKind[kindOf(object.URL)]++
	}
	platform, err := cpuPlatform(heldOfKind)
	if err != nil {
		return err
	}
	if platform == teetypes.PlatformSNP {
		return g.validateAMD()
	}
	return g.validateIntel(heldOfKind)
}

// Platform is the processor platform whose evidence the generation verifies.
func (g *Generation) Platform() teetypes.PlatformType {
	heldOfKind := map[objectKind]int{}
	for _, object := range g.Objects {
		heldOfKind[kindOf(object.URL)]++
	}
	platform, _ := cpuPlatform(heldOfKind)
	return platform
}

// cpuPlatform is SNP for a generation of AMD objects, TDX for any other.
func cpuPlatform(heldOfKind map[objectKind]int) (teetypes.PlatformType, error) {
	holdsIntel := heldOfKind[tcbInfo]+heldOfKind[qeIdentity]+heldOfKind[pckCRL]+heldOfKind[rootCRL] > 0
	holdsAMD := heldOfKind[vcek]+heldOfKind[vcekCRL] > 0
	switch {
	case holdsIntel && holdsAMD:
		return "", errors.New("objects hold both Intel and AMD collateral")
	case holdsAMD:
		return teetypes.PlatformSNP, nil
	}
	return teetypes.PlatformTDX, nil
}

func (g *Generation) validateIntel(heldOfKind map[objectKind]int) error {
	if g.SNPMinTCB != nil {
		return errors.New("snp_min_tcb applies to AMD objects only")
	}
	for _, intel := range []objectKind{tcbInfo, qeIdentity, pckCRL, rootCRL} {
		if heldOfKind[intel] != 1 {
			return fmt.Errorf("objects must hold exactly one %s, not %d", intel, heldOfKind[intel])
		}
	}
	return nil
}

func (o Object) validate() error {
	if kindOf(o.URL) == noObject {
		return fmt.Errorf("object url %q is not Intel TDX collateral, a Milan or Genoa VCEK or VCEK CRL, or an NVIDIA RIM or certificate status", o.URL)
	}
	if len(o.Body) == 0 {
		return fmt.Errorf("object %s has no body", o.URL)
	}
	if o.isServedWithIssuerChain() && !o.hasIssuerChain() {
		return fmt.Errorf("object %s requires an issuer_chain", o.URL)
	}
	if o.hasIssuerChain() && !o.isServedWithIssuerChain() {
		return fmt.Errorf("object %s takes no issuer_chain", o.URL)
	}
	return nil
}

func (g *Generation) Encode() ([]byte, error) {
	file, err := json.Marshal(g)
	if err != nil {
		return nil, fmt.Errorf("encode generation: %w", err)
	}
	return append(file, '\n'), nil
}

// Get answers a quote verifier's request from the generation alone. Its
// signature is go-tdx-guest's trust.HTTPSGetter.
func (g *Generation) Get(address string) (map[string][]string, []byte, error) {
	for _, object := range g.Objects {
		if object.URL == address {
			return object.intelHeader(), object.Body, nil
		}
	}
	return nil, nil, fmt.Errorf("the generation holds no answer for %s", address)
}

func (o Object) hasIssuerChain() bool {
	return o.IssuerChain != ""
}

func (o Object) isServedWithIssuerChain() bool {
	_, served := issuerChainHeader(o.URL)
	return served
}

// intelHeader is the response header a quote verifier reads the issuer chain from.
func (o Object) intelHeader() map[string][]string {
	name, served := issuerChainHeader(o.URL)
	if !served {
		return nil
	}
	return map[string][]string{name: {url.QueryEscape(o.IssuerChain)}}
}

// ReadFile reads a file no larger than a generation file may be.
func ReadFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	file, err := readutil.ReadAll(f, MaxBytes)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return file, nil
}

// NewIntelObject is the answer Intel gave for one of its TDX collateral
// URLs, its issuer chain decoded from the response header.
func NewIntelObject(address string, header http.Header, body []byte) (Object, error) {
	object := Object{
		URL:  address,
		Body: body,
	}
	if address == rootCRLURL {
		return object, nil
	}
	name, served := issuerChainHeader(address)
	if !served {
		return Object{}, fmt.Errorf("%s is not Intel TDX collateral", address)
	}
	encoded := header.Values(name)
	if len(encoded) != 1 {
		return Object{}, fmt.Errorf("%s requires one %s header, got %d", address, name, len(encoded))
	}
	chain, err := url.QueryUnescape(encoded[0])
	if err != nil || chain == "" {
		return Object{}, fmt.Errorf("%s header of %s is not a percent-encoded issuer chain", name, address)
	}
	object.IssuerChain = chain
	return object, nil
}

// Intel serves its root CRL without an issuer chain.
const rootCRLURL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"

const (
	rimURLPrefix               = "https://rim.attestation.nvidia.com/v1/rim/"
	certificateStatusURLPrefix = "https://ocsp.ndis.nvidia.com#cert-id="
	rimIDCharacters            = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
	maxRIMIDLength             = 128
	lowercaseHex               = "0123456789abcdef"
	decimalDigits              = "0123456789"
)

type objectKind string

const (
	noObject     objectKind = ""
	tcbInfo      objectKind = "TDX TCB Info"
	qeIdentity   objectKind = "TDX QE Identity"
	pckCRL       objectKind = "PCK CRL"
	rootCRL      objectKind = "Root CA CRL"
	vcek         objectKind = "AMD VCEK"
	vcekCRL      objectKind = "AMD VCEK CRL"
	nvidiaObject objectKind = "NVIDIA RIM or certificate status"
)

// kindOf is the kind of object a generation holds under address, noObject if it holds none there.
func kindOf(address string) objectKind {
	switch {
	case isTCBInfoURL(address):
		return tcbInfo
	case address == pcs.QeIdentityURL():
		return qeIdentity
	case isPCKCRLURL(address):
		return pckCRL
	case address == rootCRLURL:
		return rootCRL
	case isStoredVCEKURL(address):
		return vcek
	case isVCEKCRLURL(address):
		return vcekCRL
	case isRIM(address), isCertificateStatus(address):
		return nvidiaObject
	}
	return noObject
}

func isTCBInfoURL(address string) bool {
	fmspc, found := strings.CutPrefix(address, pcs.TcbInfoURL(""))
	return found && len(fmspc) == 12 && consistsOf(fmspc, lowercaseHex)
}

func isPCKCRLURL(address string) bool {
	return address == pcs.PckCrlURL("platform") || address == pcs.PckCrlURL("processor")
}

func isRIM(address string) bool {
	id, found := strings.CutPrefix(address, rimURLPrefix)
	return found && len(id) <= maxRIMIDLength && id != "." && id != ".." && consistsOf(id, rimIDCharacters)
}

func isCertificateStatus(address string) bool {
	id, found := strings.CutPrefix(address, certificateStatusURLPrefix)
	return found && len(id) == hex.EncodedLen(sha256.Size) && consistsOf(id, lowercaseHex)
}

// consistsOf reports whether text is non-empty and holds only the given characters.
func consistsOf(text, characters string) bool {
	return text != "" && strings.Trim(text, characters) == ""
}

// issuerChainHeader names the response header Intel sends the issuer chain
// of a signed object in: TCB Info, QE Identity or a PCK CRL.
func issuerChainHeader(address string) (name string, served bool) {
	switch kindOf(address) {
	case tcbInfo:
		return pcs.TcbInfoIssuerChainPhrase, true
	case qeIdentity:
		return pcs.SgxQeIdentityIssuerChainPhrase, true
	case pckCRL:
		return pcs.SgxPckCrlIssuerChainPhrase, true
	}
	return "", false
}
