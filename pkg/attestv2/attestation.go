package attestv2

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"regexp"
)

const (
	snpReportSize = 1184
	snpEventSize  = 49
	// TDX collateral is at least tcb_info, qe_identity, pck_crl and root_ca_crl.
	minTDXCollateral = 4
	minSNPCollateral = 1
	maxCollateral    = 64
)

// The patterns are the schema's. Its https path class [^\s\\] uses ECMA-262 \s,
// which also matches \v, Unicode spaces and U+FEFF.
const pemCertificate = `-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/]+\r?\n)*[A-Za-z0-9+/]+={0,2}\r?\n-----END CERTIFICATE-----`

var (
	issuerChainPattern = regexp.MustCompile(`^(?:` + pemCertificate + `(?:\r?\n|$))+$`)
	httpsPattern       = regexp.MustCompile(`^https://(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]{1,5})?(?:[/?#][^\t\n\v\f\r\p{Z}\x{FEFF}\\]*)?$`)
)

// Attestation holds the hardware evidence and encodes and decodes it by platform.
type Attestation struct{ Platform PlatformAttestation }

// PlatformAttestation is TDXAttestation or SNPAttestation.
type PlatformAttestation interface {
	validated
	platformAttestation()
}

// TDXAttestation is a TDX quote with its Intel collateral.
type TDXAttestation struct {
	Platform   string       `json:"platform"`
	Evidence   TDXEvidence  `json:"evidence"`
	Collateral []Collateral `json:"collateral"`
}

type TDXEvidence struct {
	Quote B64 `json:"quote"`
}

// SNPAttestation is an SNP report with its AMD collateral.
type SNPAttestation struct {
	Platform   string       `json:"platform"`
	Evidence   SNPEvidence  `json:"evidence"`
	Collateral []Collateral `json:"collateral"`
}

type SNPEvidence struct {
	AttestationReport B64          `json:"attestation_report"`
	CertChain         SNPCertChain `json:"cert_chain"`
	EventLog          B64          `json:"event_log"`
}

// SNPCertChain holds the DER VCEK certificate.
type SNPCertChain struct {
	VCEK B64 `json:"vcek"`
}

// Collateral is one attached piece of vendor collateral.
type Collateral struct {
	URL         string `json:"url"`
	Body        B64    `json:"body"`
	IssuerChain string `json:"issuer_chain,omitempty"`
}

// MarshalJSON encodes the attestation of its platform.
func (a Attestation) MarshalJSON() ([]byte, error) { return jsonv2.Marshal(a.Platform, encodeOptions) }

// UnmarshalJSON selects TDXAttestation or SNPAttestation by platform and
// decodes it as strictly as DecodeBundle does, without a size cap of its own.
func (a *Attestation) UnmarshalJSON(data []byte) error {
	var err error
	switch memberString(data, "platform") {
	case "tdx":
		a.Platform, err = decodeExact[TDXAttestation](data, math.MaxInt)
	case "snp":
		a.Platform, err = decodeExact[SNPAttestation](data, math.MaxInt)
	default:
		err = errors.New("attestation must be an object with platform tdx or snp")
	}
	return err
}

func (TDXAttestation) platformAttestation() {}
func (SNPAttestation) platformAttestation() {}

func (a TDXAttestation) validate() error {
	return errors.Join(
		require(a.Platform == "tdx", "tdx attestation needs platform tdx"),
		validateCollateral(a.Collateral, minTDXCollateral),
	)
}

func (a SNPAttestation) validate() error {
	return errors.Join(
		require(a.Platform == "snp", "snp attestation needs platform snp"),
		require(len(a.Evidence.AttestationReport) == snpReportSize, "snp attestation_report must be 1184 bytes"),
		require(len(a.Evidence.EventLog)%snpEventSize == 0, "snp event_log must hold whole 49-byte records"),
		validateCollateral(a.Collateral, minSNPCollateral),
	)
}

func validateCollateral(pieces []Collateral, minPieces int) error {
	if len(pieces) < minPieces || len(pieces) > maxCollateral {
		return fmt.Errorf("collateral needs %d to %d pieces", minPieces, maxCollateral)
	}
	urls := make(map[string]bool, len(pieces))
	for i, c := range pieces {
		if err := c.validate(); err != nil {
			return fmt.Errorf("collateral %d: %w", i, err)
		}
		if urls[c.URL] {
			return fmt.Errorf("collateral %d: url repeats an earlier piece", i)
		}
		urls[c.URL] = true
	}
	return nil
}

func (c Collateral) validate() error {
	return errors.Join(
		require(httpsPattern.MatchString(c.URL), "url must be https"),
		require(c.IssuerChain == "" || issuerChainPattern.MatchString(c.IssuerChain), "issuer_chain must be raw PEM certificates"),
	)
}

func memberString(object []byte, key string) string {
	var members map[string]json.RawMessage
	var s string
	if json.Unmarshal(object, &members) != nil || json.Unmarshal(members[key], &s) != nil {
		return ""
	}
	return s
}
