package localverify

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	"github.com/google/go-sev-guest/verify/trust"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
)

// vcekCRLNumberFloor is the CRL Number AMD served for each family on
// 2026-10-14. Raise it with attestation-rs's VersionFloors.
var vcekCRLNumberFloor = map[string]int64{
	"Milan": 12,
	"Genoa": 11,
}

// CheckedAMDGeneration is an AMD generation whose every AMD object
// CheckAMDGeneration proved.
type CheckedAMDGeneration struct {
	generation *generation.Generation
}

// CheckAMDGeneration requires every AMD object of an AMD generation to be
// valid at its preparation time under AMD's bundled roots: each family's VCEK
// CRL current and not revoking its ASK, and each VCEK issued for the chip and
// TCB its URL names, at or above its family's minimum TCB.
func CheckAMDGeneration(g *generation.Generation) (CheckedAMDGeneration, error) {
	if err := checkAMDObjects(g); err != nil {
		return CheckedAMDGeneration{}, err
	}
	return CheckedAMDGeneration{generation: g}, nil
}

func checkAMDObjects(g *generation.Generation) error {
	if g.Platform() != teetypes.PlatformSNP {
		return fmt.Errorf("the generation holds %s collateral, not AMD", g.Platform())
	}
	enrolled := g.VCEKs()
	for _, family := range familiesOf(enrolled) {
		roots, err := trust.GetDefaultRootCerts(family)
		if err != nil {
			return err
		}
		crl, err := g.VCEKCRL(family)
		if err != nil {
			return err
		}
		if err := checkVCEKCRL(crl, roots.ProductCerts, vcekCRLNumberFloor[family], g.PreparedAt); err != nil {
			return fmt.Errorf("%s VCEK CRL: %w", family, err)
		}
	}
	for _, vcek := range enrolled {
		roots, err := trust.GetDefaultRootCerts(vcek.Family)
		if err != nil {
			return err
		}
		if err := checkEnrolledVCEK(vcek, roots.ProductCerts, g.PreparedAt); err != nil {
			return fmt.Errorf("VCEK %s chip %x at TCB %s: %w", vcek.Family, vcek.ChipID[:8], tcbString(vcek.TCB), err)
		}
	}
	return nil
}

func familiesOf(enrolled []generation.EnrolledVCEK) []string {
	var families []string
	for _, vcek := range enrolled {
		if !slices.Contains(families, vcek.Family) {
			families = append(families, vcek.Family)
		}
	}
	return families
}

// checkVCEKCRL requires an ARK-signed CRL, current at, numbered at or above
// floor, that does not revoke the ASK.
func checkVCEKCRL(der []byte, roots *trust.ProductCerts, floor int64, at time.Time) error {
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return err
	}
	if len(crl.Raw) != len(der) {
		return fmt.Errorf("has trailing bytes")
	}
	if !bytes.Equal(crl.RawIssuer, roots.Ark.RawSubject) {
		return fmt.Errorf("issued by %s, not %s", crl.Issuer, roots.Ark.Subject)
	}
	if err := crl.CheckSignatureFrom(roots.Ark); err != nil {
		return err
	}
	if crl.NextUpdate.IsZero() {
		return fmt.Errorf("has no nextUpdate")
	}
	if at.Before(crl.ThisUpdate) || at.After(crl.NextUpdate) {
		return fmt.Errorf("is current from %s to %s, not at %s", crl.ThisUpdate.UTC(), crl.NextUpdate.UTC(), at.UTC())
	}
	if crl.Number == nil || crl.Number.Cmp(big.NewInt(floor)) < 0 {
		return fmt.Errorf("CRL Number %v is below %d", crl.Number, floor)
	}
	for _, revoked := range crl.RevokedCertificateEntries {
		if revoked.SerialNumber.Cmp(roots.Ask.SerialNumber) == 0 {
			return fmt.Errorf("revokes the ASK")
		}
	}
	return nil
}

// checkEnrolledVCEK requires a VCEK the ASK issued, valid at, for the
// family, chip and TCB it is enrolled under, and at or above its family's
// minimum TCB.
func checkEnrolledVCEK(vcek generation.EnrolledVCEK, roots *trust.ProductCerts, at time.Time) error {
	cert, err := x509.ParseCertificate(vcek.DER)
	if err != nil {
		return err
	}
	if _, err := cert.Verify(*roots.X509Options(at, abi.VcekReportSigner)); err != nil {
		return err
	}
	issuedFor, err := kds.VcekCertificateExtensions(cert)
	if err != nil {
		return err
	}
	if family := kds.ProductLineOfProductName(issuedFor.ProductName); family != vcek.Family {
		return fmt.Errorf("is issued for a %s processor", family)
	}
	if !bytes.Equal(issuedFor.HWID, vcek.ChipID[:]) {
		return fmt.Errorf("is issued for another chip")
	}
	if tcb := snpTCBOf(issuedFor.TCBVersion); tcb != vcek.TCB {
		return fmt.Errorf("is issued for TCB %s", tcbString(tcb))
	}
	if !meetsMinTCB(vcek.TCB, vcek.MinTCB) {
		return fmt.Errorf("is below the family's minimum TCB %s", tcbString(vcek.MinTCB))
	}
	return nil
}

func snpTCBOf(version kds.TCBVersion) teetypes.SnpTcb {
	parts := kds.DecomposeTCBVersion(version)
	return teetypes.SnpTcb{
		Bootloader: parts.BlSpl,
		Tee:        parts.TeeSpl,
		Snp:        parts.SnpSpl,
		Microcode:  parts.UcodeSpl,
	}
}

// meetsMinTCB compares component by component: no component makes up for another.
func meetsMinTCB(tcb, minimum teetypes.SnpTcb) bool {
	return tcb.Bootloader >= minimum.Bootloader &&
		tcb.Tee >= minimum.Tee &&
		tcb.Snp >= minimum.Snp &&
		tcb.Microcode >= minimum.Microcode
}

func tcbString(tcb teetypes.SnpTcb) string {
	return fmt.Sprintf("%d.%d.%d.%d", tcb.Bootloader, tcb.Tee, tcb.Snp, tcb.Microcode)
}
