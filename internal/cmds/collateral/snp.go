package collateral

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	sigsjson "sigs.k8s.io/json"

	"github.com/confidential-dot-ai/attestation-go/attestation/snp"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/fileutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/localverify"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/strictjson"
)

// collateralFlags select the enrolled evidence: a TDX quote by default, SEV-SNP reports with --amd-collateral.
type collateralFlags struct {
	amd           bool
	minTCBPath    string
	inventoryPath string
	enrollments   []string
}

func (f *collateralFlags) bind(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.BoolVar(&f.amd, "amd-collateral", false, "enroll SEV-SNP reports and AMD objects instead of a TDX quote and Intel objects")
	flags.StringVar(&f.minTCBPath, "min-tcb", "", `with --amd-collateral, JSON file of each processor family's minimum TCB, e.g. {"Genoa":{"bootloader":10,"tee":0,"snp":27,"microcode":28}}`)
	flags.StringVar(&f.inventoryPath, "chips", "", "with --amd-collateral, file of the chip IDs the cluster may run on, one 128-character hex ID per line")
	flags.StringArrayVar(&f.enrollments, "enroll", nil, "with --amd-collateral, REPORT=CHALLENGE: a raw SNP report from an inventory chip and the 64 raw bytes its REPORT_DATA holds; repeatable")
	cmd.MarkFlagsRequiredTogether("amd-collateral", "min-tcb", "chips", "enroll")
}

// evidence reads the enrolled evidence the flags and args name, and returns
// the generation file args name after it.
func (f *collateralFlags) evidence(args []string) (enrolledEvidence, string, error) {
	if !f.amd {
		if len(args) != 2 {
			return nil, "", fmt.Errorf("takes RAW-QUOTE and a generation file, or --amd-collateral and a generation file; got %d arguments", len(args))
		}
		return tdxQuote{path: args[0]}, args[1], nil
	}
	if len(args) != 1 {
		return nil, "", fmt.Errorf("--amd-collateral takes a generation file alone; got %d arguments", len(args))
	}
	reviewed, err := f.read()
	return reviewed, args[0], err
}

// reviewedSNPInputs are an operator's minimum TCBs, chip inventory and
// enrolled reports, read and well-formed.
type reviewedSNPInputs struct {
	minTCB      map[string]generation.MinTCB
	inventory   map[[64]byte]bool
	enrollments []enrollment
}

// enrollment is a raw SNP report and the challenge its REPORT_DATA must equal.
type enrollment struct {
	path      string
	report    []byte
	challenge []byte
}

const (
	maxInputBytes  = 64 << 10
	challengeBytes = 64
)

func (f *collateralFlags) read() (reviewedSNPInputs, error) {
	minTCB, err := readMinTCB(f.minTCBPath)
	if err != nil {
		return reviewedSNPInputs{}, err
	}
	inventory, err := readInventory(f.inventoryPath)
	if err != nil {
		return reviewedSNPInputs{}, err
	}
	var enrollments []enrollment
	for _, flag := range f.enrollments {
		enrolled, err := readEnrollment(flag)
		if err != nil {
			return reviewedSNPInputs{}, err
		}
		enrollments = append(enrollments, enrolled)
	}
	return reviewedSNPInputs{minTCB: minTCB, inventory: inventory, enrollments: enrollments}, nil
}

func readMinTCB(path string) (map[string]generation.MinTCB, error) {
	data, err := readInput(path)
	if err != nil {
		return nil, err
	}
	if err := strictjson.Validate(data); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var minTCB map[string]generation.MinTCB
	unknownOrMiscasedFields, err := sigsjson.UnmarshalStrict(data, &minTCB)
	if err := errors.Join(append(unknownOrMiscasedFields, err)...); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return minTCB, nil
}

func readInventory(path string) (map[[64]byte]bool, error) {
	data, err := readInput(path)
	if err != nil {
		return nil, err
	}
	inventory := map[[64]byte]bool{}
	for line := range strings.Lines(string(data)) {
		chipHex := strings.TrimSpace(line)
		if chipHex == "" {
			continue
		}
		chipID, err := hex.DecodeString(chipHex)
		if err != nil || len(chipID) != 64 || chipHex != strings.ToLower(chipHex) {
			return nil, fmt.Errorf("%s: a line is not a 128-character lowercase hex chip ID", path)
		}
		if inventory[[64]byte(chipID)] {
			return nil, fmt.Errorf("%s lists chip %s twice", path, chipHex)
		}
		inventory[[64]byte(chipID)] = true
	}
	if len(inventory) == 0 {
		return nil, fmt.Errorf("%s lists no chip", path)
	}
	return inventory, nil
}

func readEnrollment(flag string) (enrollment, error) {
	reportPath, challengePath, found := strings.Cut(flag, "=")
	if !found {
		return enrollment{}, fmt.Errorf("--enroll %q is not REPORT=CHALLENGE", flag)
	}
	report, err := readInput(reportPath)
	if err != nil {
		return enrollment{}, err
	}
	challenge, err := readInput(challengePath)
	if err != nil {
		return enrollment{}, err
	}
	if len(challenge) != challengeBytes {
		return enrollment{}, fmt.Errorf("challenge %s is %d bytes, not %d", challengePath, len(challenge), challengeBytes)
	}
	return enrollment{path: reportPath, report: report, challenge: challenge}, nil
}

func readInput(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := readutil.ReadAll(f, maxInputBytes)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}

func (reviewed reviewedSNPInputs) prepare(ctx context.Context, vendor vendorConnection, out string, w io.Writer) error {
	connected := snpPreparation{
		amd: vendor.client,
		now: vendor.now,
	}
	return connected.run(ctx, reviewed, out, w)
}

func (reviewed reviewedSNPInputs) check(ctx context.Context, generationPath string, w io.Writer) error {
	file, err := generation.ReadFile(generationPath)
	if err != nil {
		return err
	}
	carried, err := generation.Parse(file)
	if err != nil {
		return err
	}
	if err := reviewed.verify(ctx, carried); err != nil {
		return err
	}
	return reportSNP(w, file, carried)
}

type snpPreparation struct {
	amd *http.Client
	now func() time.Time
}

func (p snpPreparation) run(ctx context.Context, reviewed reviewedSNPInputs, out string, w io.Writer) error {
	objects, err := p.fetchAMDObjects(ctx, reviewed.enrollments)
	if err != nil {
		return err
	}
	fetched := generation.Generation{
		PreparedAt: nextWholeSecond(p.now),
		SNPMinTCB:  reviewed.minTCB,
		Objects:    objects,
	}
	file, err := fetched.Encode()
	if err != nil {
		return err
	}
	// INVARIANT: a generation is written only if its file alone passes the checks check replays.
	written, err := generation.Parse(file)
	if err != nil {
		return err
	}
	if err := reviewed.verify(ctx, written); err != nil {
		return fmt.Errorf("the fetched objects do not enroll the reviewed chips by themselves: %w", err)
	}
	if err := fileutil.WriteNew(out, file, 0o644); err != nil {
		return err
	}
	return reportSNP(w, file, written)
}

// fetchAMDObjects returns the VCEK each report names and the VCEK CRL of
// each family, sorted by URL. Every fetch is over when it returns.
func (p snpPreparation) fetchAMDObjects(ctx context.Context, enrollments []enrollment) ([]generation.Object, error) {
	fetched := map[string]generation.Object{}
	families := map[string]bool{}
	kds := &amdCapture{ctx: ctx, client: p.amd}
	for _, enrolled := range enrollments {
		kds.record = func(address string, body []byte) error {
			object, err := generation.NewVCEKObject(address, body)
			if err != nil {
				return err
			}
			fetched[object.URL] = object
			return nil
		}
		params := teetypes.VerifyParams{ExpectedReportData: enrolled.challenge}
		if _, err := snp.VerifyReportContext(ctx, enrolled.report, nil, params, teetypes.PlatformSNP, snp.MinReportVersion, snp.Options{Getter: kds}); err != nil {
			return nil, fmt.Errorf("report %s: %w", enrolled.path, err)
		}
	}
	vceks := generation.Generation{Objects: slices.Collect(maps.Values(fetched))}
	for _, vcek := range vceks.VCEKs() {
		families[vcek.Family] = true
	}
	kds.record = func(address string, body []byte) error {
		fetched[address] = generation.Object{URL: address, Body: body}
		return nil
	}
	for _, family := range slices.Sorted(maps.Keys(families)) {
		if _, err := kds.Get(generation.VCEKCRLURL(family)); err != nil {
			return nil, err
		}
	}
	var objects []generation.Object
	for _, address := range slices.Sorted(maps.Keys(fetched)) {
		objects = append(objects, fetched[address])
	}
	return objects, nil
}

// verify requires the generation to enroll exactly the reviewed chips at the
// reviewed minimum TCBs, and each of its VCEKs to verify a reviewed report
// against its challenge, judged at its preparation time.
func (reviewed reviewedSNPInputs) verify(ctx context.Context, g *generation.Generation) error {
	checked, err := localverify.CheckAMDGeneration(g)
	if err != nil {
		return err
	}
	if !maps.Equal(g.SNPMinTCB, reviewed.minTCB) {
		return errors.New("the generation's minimum TCBs differ from --min-tcb")
	}
	replayed := map[[64]byte]map[teetypes.SnpTcb]bool{}
	for _, enrolled := range reviewed.enrollments {
		vcek, err := verifyEnrollment(ctx, enrolled, checked)
		if err != nil {
			return fmt.Errorf("report %s: %w", enrolled.path, err)
		}
		if !reviewed.inventory[vcek.ChipID] {
			return fmt.Errorf("report %s is from chip %x, which the inventory does not list", enrolled.path, vcek.ChipID)
		}
		if replayed[vcek.ChipID] == nil {
			replayed[vcek.ChipID] = map[teetypes.SnpTcb]bool{}
		}
		replayed[vcek.ChipID][vcek.TCB] = true
	}
	for chipID := range reviewed.inventory {
		if replayed[chipID] == nil {
			return fmt.Errorf("no report enrolls inventory chip %x", chipID)
		}
	}
	for _, vcek := range g.VCEKs() {
		if !replayed[vcek.ChipID][vcek.TCB] {
			return fmt.Errorf("no report verifies with the %s VCEK of chip %x at TCB %s", vcek.Family, vcek.ChipID, tcbString(vcek.TCB))
		}
	}
	return nil
}

// verifyEnrollment returns the enrolled VCEK a report verifies with against
// its challenge, from the generation alone.
func verifyEnrollment(ctx context.Context, enrolled enrollment, checked localverify.CheckedAMDGeneration) (generation.EnrolledVCEK, error) {
	vcek, err := localverify.EnrolledVCEKNamedBy(ctx, enrolled.report, checked)
	if err != nil {
		return generation.EnrolledVCEK{}, err
	}
	p := localverify.Params{}
	p.ExpectedReportData = enrolled.challenge
	if _, err := localverify.VerifySiteSNPReport(ctx, enrolled.report, checked, p); err != nil {
		return generation.EnrolledVCEK{}, err
	}
	return vcek, nil
}

func reportSNP(w io.Writer, file []byte, g *generation.Generation) error {
	var lines []string
	for _, vcek := range g.VCEKs() {
		lines = append(lines, fmt.Sprintf("enrolled %s chip %x at TCB %s", vcek.Family, vcek.ChipID, tcbString(vcek.TCB)))
	}
	slices.Sort(lines)
	for _, family := range slices.Sorted(maps.Keys(g.SNPMinTCB)) {
		minimum := g.SNPMinTCB[family]
		lines = append(lines, fmt.Sprintf("minimum TCB %s %d.%d.%d.%d", family, minimum.Bootloader, minimum.TEE, minimum.SNP, minimum.Microcode))
	}
	if _, err := io.WriteString(w, strings.Join(lines, "\n")+"\n"); err != nil {
		return err
	}
	return report(w, file, g.PreparedAt)
}

func tcbString(tcb teetypes.SnpTcb) string {
	return fmt.Sprintf("%d.%d.%d.%d", tcb.Bootloader, tcb.Tee, tcb.Snp, tcb.Microcode)
}

// amdCapture fetches AMD KDS objects and records each one it returns.
type amdCapture struct {
	ctx    context.Context
	client *http.Client
	record func(address string, body []byte) error
}

func (c *amdCapture) Get(address string) ([]byte, error) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	if !isAMDKDSURL(req.URL) {
		return nil, fmt.Errorf("unexpected AMD object origin %s", req.URL.Host)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch AMD object %s: %s", address, resp.Status)
	}
	body, err := readObject(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("fetch AMD object %s: %w", address, err)
	}
	if err := c.record(address, body); err != nil {
		return nil, err
	}
	return bytes.Clone(body), nil
}

func isAMDKDSURL(u *url.URL) bool {
	return u.Scheme == "https" && u.User == nil && u.Host == "kdsintf.amd.com"
}
