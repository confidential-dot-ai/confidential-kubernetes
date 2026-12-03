package generation

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	sigsjson "sigs.k8s.io/json"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// amdVCEKService is where AMD's Key Distribution Service publishes VCEKs and their CRLs.
const amdVCEKService = "https://kdsintf.amd.com/vcek/v1/"

// snpFamilies are the processor families a generation enrolls chips of.
var snpFamilies = []string{"Milan", "Genoa"}

// MinTCB is the operator's minimum for each firmware component of one processor family.
type MinTCB struct {
	Bootloader uint8 `json:"bootloader"`
	TEE        uint8 `json:"tee"`
	SNP        uint8 `json:"snp"`
	Microcode  uint8 `json:"microcode"`
}

// UnmarshalJSON requires all four components.
func (m *MinTCB) UnmarshalJSON(data []byte) error {
	var components struct {
		Bootloader *uint8 `json:"bootloader"`
		TEE        *uint8 `json:"tee"`
		SNP        *uint8 `json:"snp"`
		Microcode  *uint8 `json:"microcode"`
	}
	unknownOrMiscasedFields, err := sigsjson.UnmarshalStrict(data, &components)
	if err := errors.Join(append(unknownOrMiscasedFields, err)...); err != nil {
		return err
	}
	if components.Bootloader == nil || components.TEE == nil || components.SNP == nil || components.Microcode == nil {
		return errors.New("a minimum TCB requires bootloader, tee, snp and microcode")
	}
	*m = MinTCB{
		Bootloader: *components.Bootloader,
		TEE:        *components.TEE,
		SNP:        *components.SNP,
		Microcode:  *components.Microcode,
	}
	return nil
}

func (m MinTCB) snpTCB() teetypes.SnpTcb {
	return teetypes.SnpTcb{
		Bootloader: m.Bootloader,
		Tee:        m.TEE,
		Snp:        m.SNP,
		Microcode:  m.Microcode,
	}
}

// EnrolledVCEK is a VCEK the generation holds, for one chip at one reported
// TCB, and the minimum TCB of its processor family.
type EnrolledVCEK struct {
	Family string
	ChipID [64]byte
	TCB    teetypes.SnpTcb
	DER    []byte
	MinTCB teetypes.SnpTcb
}

// VCEKs are the generation's enrolled VCEKs, in file order.
func (g *Generation) VCEKs() []EnrolledVCEK {
	var enrolled []EnrolledVCEK
	for _, object := range g.Objects {
		if id, isVCEK := storedVCEKIdentity(object.URL); isVCEK {
			enrolled = append(enrolled, g.enrolled(id, object.Body))
		}
	}
	return enrolled
}

// EnrolledVCEKAt returns the VCEK held for the chip and reported TCB a KDS
// VCEK URL names, whatever decimal spelling the URL gives the TCB.
func (g *Generation) EnrolledVCEKAt(kdsURL string) (EnrolledVCEK, error) {
	named, ok := parseVCEKURL(kdsURL)
	if !ok {
		return EnrolledVCEK{}, fmt.Errorf("%s does not name a Milan or Genoa VCEK", kdsURL)
	}
	for _, enrolled := range g.VCEKs() {
		if enrolled.Family == named.family && enrolled.ChipID == named.chipID && enrolled.TCB == named.tcb {
			return enrolled, nil
		}
	}
	return EnrolledVCEK{}, fmt.Errorf("the generation enrolls no VCEK for %s", kdsURL)
}

// VCEKCRL is the AMD VCEK CRL the generation holds for family.
func (g *Generation) VCEKCRL(family string) ([]byte, error) {
	for _, object := range g.Objects {
		if object.URL == VCEKCRLURL(family) {
			return object.Body, nil
		}
	}
	return nil, fmt.Errorf("the generation holds no %s VCEK CRL", family)
}

func (g *Generation) enrolled(id vcekIdentity, der []byte) EnrolledVCEK {
	return EnrolledVCEK{
		Family: id.family,
		ChipID: id.chipID,
		TCB:    id.tcb,
		DER:    der,
		MinTCB: g.SNPMinTCB[id.family].snpTCB(),
	}
}

// validateAMD requires a whole-second preparation time, and a VCEK CRL and
// a minimum TCB for each family with an enrolled chip and for no other.
func (g *Generation) validateAMD() error {
	if g.PreparedAt.Nanosecond() != 0 {
		return errors.New("prepared_at of an AMD generation must be a whole second")
	}
	enrolledFamilies := map[string]bool{}
	for _, enrolled := range g.VCEKs() {
		enrolledFamilies[enrolled.Family] = true
	}
	for _, family := range snpFamilies {
		hasCRL := g.holds(VCEKCRLURL(family))
		minTCB, hasMinTCB := g.SNPMinTCB[family]
		switch {
		case enrolledFamilies[family] && !hasCRL:
			return fmt.Errorf("the generation enrolls a %s chip and holds no %s VCEK CRL", family, family)
		case enrolledFamilies[family] && !hasMinTCB:
			return fmt.Errorf("the generation enrolls a %s chip and snp_min_tcb has no %s entry", family, family)
		case !enrolledFamilies[family] && hasCRL:
			return fmt.Errorf("the generation holds a %s VCEK CRL and enrolls no %s chip", family, family)
		case !enrolledFamilies[family] && hasMinTCB:
			return fmt.Errorf("snp_min_tcb has a %s entry and the generation enrolls no %s chip", family, family)
		case hasMinTCB && minTCB == MinTCB{}:
			return fmt.Errorf("snp_min_tcb for %s is all zero", family)
		}
	}
	for family := range g.SNPMinTCB {
		if !slices.Contains(snpFamilies, family) {
			return fmt.Errorf("snp_min_tcb names %q, not Milan or Genoa", family)
		}
	}
	return nil
}

func (g *Generation) holds(address string) bool {
	return slices.ContainsFunc(g.Objects, func(o Object) bool { return o.URL == address })
}

// vcekIdentity is the chip and reported TCB a VCEK is issued for.
type vcekIdentity struct {
	family string
	chipID [64]byte
	tcb    teetypes.SnpTcb
}

// url is the identity in the spelling of attestation-rs's Vcek::url.
func (id vcekIdentity) url() string {
	return fmt.Sprintf("%s%s/%s?blSPL=%02d&teeSPL=%02d&snpSPL=%02d&ucodeSPL=%02d",
		amdVCEKService, id.family, hex.EncodeToString(id.chipID[:]),
		id.tcb.Bootloader, id.tcb.Tee, id.tcb.Snp, id.tcb.Microcode)
}

// storedVCEKIdentity reads the identity of a VCEK URL in a generation, which
// must be the identity's canonical spelling.
func storedVCEKIdentity(address string) (vcekIdentity, bool) {
	id, ok := parseVCEKURL(address)
	return id, ok && id.url() == address
}

// NewVCEKObject is the VCEK AMD served for the chip and reported TCB address
// names, under that identity's spelling in a generation.
func NewVCEKObject(address string, der []byte) (Object, error) {
	id, ok := parseVCEKURL(address)
	if !ok {
		return Object{}, fmt.Errorf("%s does not name a Milan or Genoa VCEK", address)
	}
	return Object{URL: id.url(), Body: der}, nil
}

func isStoredVCEKURL(address string) bool {
	_, ok := storedVCEKIdentity(address)
	return ok
}

// parseVCEKURL reads the identity a Milan or Genoa VCEK URL names.
func parseVCEKURL(address string) (vcekIdentity, bool) {
	path, query, _ := strings.Cut(address, "?")
	familyAndChip, found := strings.CutPrefix(path, amdVCEKService)
	if !found {
		return vcekIdentity{}, false
	}
	family, chipHex, _ := strings.Cut(familyAndChip, "/")
	chipID, err := hex.DecodeString(chipHex)
	if !slices.Contains(snpFamilies, family) || !isChipID(chipHex) || err != nil {
		return vcekIdentity{}, false
	}
	id := vcekIdentity{family: family, chipID: [64]byte(chipID)}
	components := strings.Split(query, "&")
	if len(components) != 4 {
		return vcekIdentity{}, false
	}
	var ok [4]bool
	id.tcb.Bootloader, ok[0] = securityVersion(components[0], "blSPL")
	id.tcb.Tee, ok[1] = securityVersion(components[1], "teeSPL")
	id.tcb.Snp, ok[2] = securityVersion(components[2], "snpSPL")
	id.tcb.Microcode, ok[3] = securityVersion(components[3], "ucodeSPL")
	return id, ok == [4]bool{true, true, true, true}
}

// isChipID reports whether text is a full 64-byte chip ID in lowercase hex.
func isChipID(text string) bool {
	return len(text) == hex.EncodedLen(64) && consistsOf(text, lowercaseHex)
}

// securityVersion reads name=N, N a decimal security patch level of one component.
func securityVersion(component, name string) (uint8, bool) {
	value, found := strings.CutPrefix(component, name+"=")
	if !found || !consistsOf(value, decimalDigits) {
		return 0, false
	}
	version, err := strconv.ParseUint(value, 10, 8)
	return uint8(version), err == nil
}

// VCEKCRLURL is where AMD publishes the VCEK CRL of family.
func VCEKCRLURL(family string) string {
	return amdVCEKService + family + "/crl"
}

func isVCEKCRLURL(address string) bool {
	return slices.ContainsFunc(snpFamilies, func(family string) bool { return address == VCEKCRLURL(family) })
}
