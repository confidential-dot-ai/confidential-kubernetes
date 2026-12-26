//go:build !c8s_node

package worker

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/registrymirror"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
)

// The worker image's measurements: its launch digest, and on TDX its kernel
// and command-line registers.
var (
	workerDigest   = bytes.Repeat([]byte{0x77}, refvalues.DigestSize)
	workerRTMRs    = map[int][]byte{1: bytes.Repeat([]byte{0x71}, refvalues.DigestSize), 2: bytes.Repeat([]byte{0x72}, refvalues.DigestSize)}
	workerFamilies = []teetypes.Family{teetypes.FamilySNP, teetypes.FamilyTDX}
)

// admitFixture is a worker document and what Admit checks it against: the Trust Authority
// pin it carries, the worker image, and a cluster certifying one anchored
// server image.
type admitFixture struct {
	family   teetypes.Family
	doc      Document
	document []byte
	in       AdmitInputs
}

func newAdmitFixture(t *testing.T, family teetypes.Family) admitFixture {
	t.Helper()
	doc := testDocument(t)
	worker := remote.ImagePin{Name: "worker", Digest: workerDigest}
	if family == teetypes.FamilyTDX {
		worker.Registers = workerRTMRs
	}
	server := remote.ImagePin{Name: "server", Digest: bytes.Repeat([]byte{0x55}, refvalues.DigestSize), Anchor: []byte(publicKeyPEM(t))}
	return admitFixture{
		family:   family,
		doc:      doc,
		document: marshalDocument(t, doc),
		in: AdmitInputs{
			TAPin:       []byte(doc.TA.Measurements),
			WorkerImage: formatPins(t, family, worker),
			Nodes:       formatPins(t, family, server),
		},
	}
}

func formatPins(t *testing.T, family teetypes.Family, images ...remote.ImagePin) []byte {
	t.Helper()
	data, err := refvalues.Format(refvalues.ReferenceValues{Family: family, Images: images})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func admitted(t *testing.T, f admitFixture, document []byte) Admission {
	t.Helper()
	a, err := Admit(bytes.NewReader(document), f.in)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// independentDigest is the launch file digest of document on family, computed
// without the code under test.
func independentDigest(family teetypes.Family, document []byte) []byte {
	if family == teetypes.FamilyTDX {
		digest := sha512.Sum384(document)
		return digest[:]
	}
	digest := sha256.Sum256(document)
	return digest[:]
}

func TestAdmitAddsTheWorkerImageBoundToTheDocumentsBytes(t *testing.T) {
	for _, family := range workerFamilies {
		t.Run(string(family), func(t *testing.T) {
			f := newAdmitFixture(t, family)
			current, _ := refvalues.Parse(f.in.Nodes)
			got, err := refvalues.Parse(admitted(t, f, f.document).Nodes)
			if err != nil {
				t.Fatal(err)
			}
			missing, extra := refvalues.Diff(current, got)
			if got.Family != family || len(missing) != 0 || len(extra) != 1 {
				t.Fatalf("admitted set drops %d entries and adds %d, want the set in force and one worker entry", len(missing), len(extra))
			}
			want := independentDigest(family, f.document)
			if !bytes.Equal(extra[0].LaunchFileDigest, want) || !bytes.Equal(extra[0].Digest, workerDigest) {
				t.Fatalf("worker entry = %+v, want the worker image bound to digest %x", extra[0], want)
			}
			if extra[0].Name != "worker-"+hex.EncodeToString(want[:6]) {
				t.Fatalf("worker entry is named %q", extra[0].Name)
			}
		})
	}
}

func TestAdmitPrintsTheFactsTheDocumentCarries(t *testing.T) {
	f := newAdmitFixture(t, teetypes.FamilySNP)
	f.doc.Router.ProxyProtocolPeers = []string{"10.0.0.0/8", "2001:db8::/32"}
	f.doc.Router.LongKeepAliveWorkloads = []string{"api", "api-blue"}
	f.document = marshalDocument(t, f.doc)
	var report strings.Builder
	if err := admitted(t, f, f.document).Report(&report); err != nil {
		t.Fatal(err)
	}
	stdout := report.String()
	block, _ := pem.Decode([]byte(f.doc.Kubernetes.CACertificate))
	fingerprint := sha256.Sum256(block.Bytes)
	for _, fact := range []string{
		"API server                    acme.k8s.example:443\n",
		"CA subject                    \"CN=kubernetes\"\n",
		"CA SHA-256                    " + hex.EncodeToString(fingerprint[:]) + "\n",
		"pod range                     10.52.0.0/16\n",
		"Service range                 10.53.0.0/16\n",
		"cluster DNS                   10.53.0.10\n",
		"Trust Authority address       ta.acme.example:8443\n",
		"Trust Authority chain         none\n",
		"router TLS SAN                c8s.acme.example\n",
		"router hostnames              api.acme.example\n",
		"router PROXY protocol peers   10.0.0.0/8, 2001:db8::/32\n",
		"router 10s idle workloads     api, api-blue\n",
		"registry mirrors              none\n",
		"Signing certifies these node images:\n  server\n",
		"  worker-" + hex.EncodeToString(independentDigest(f.family, f.document)[:6]) + "  bound to this document, launch_file_digest " + hex.EncodeToString(independentDigest(f.family, f.document)) + "\n",
	} {
		if !strings.Contains(stdout, fact) {
			t.Errorf("stdout lacks %q:\n%s", fact, stdout)
		}
	}
}

func TestAdmitPrintsNoProxyProtocolPeersAsNone(t *testing.T) {
	f := newAdmitFixture(t, teetypes.FamilySNP)
	var report strings.Builder
	if err := admitted(t, f, f.document).Report(&report); err != nil {
		t.Fatal(err)
	}
	if want := "router PROXY protocol peers   none\n"; !strings.Contains(report.String(), want) {
		t.Errorf("stdout lacks %q:\n%s", want, report.String())
	}
}

// differentOnSecondRead serves first to its end, then second to a reader that
// reads it again.
type differentOnSecondRead struct {
	current, second *bytes.Reader
}

func (r *differentOnSecondRead) Read(p []byte) (int, error) {
	n, err := r.current.Read(p)
	if errors.Is(err, io.EOF) {
		r.current = r.second
	}
	return n, err
}

func TestAdmitReadsTheDocumentOnce(t *testing.T) {
	f := newAdmitFixture(t, teetypes.FamilyTDX)
	other := f.doc
	other.Kubernetes.APIServer = "evil.example:443"
	document := &differentOnSecondRead{current: bytes.NewReader(f.document), second: bytes.NewReader(marshalDocument(t, other))}
	got, err := Admit(document, f.in)
	if err != nil {
		t.Fatal(err)
	}
	want := admitted(t, f, f.document)
	if !bytes.Equal(got.Nodes, want.Nodes) || got.document.Kubernetes.APIServer != f.doc.Kubernetes.APIServer {
		t.Fatal("a second read of the document changed what Admit returned")
	}
	if !bytes.Equal(got.digest, independentDigest(f.family, f.document)) {
		t.Fatalf("Admit bound digest %x, want the first read's", got.digest)
	}
}

func TestAdmitRefusesWhatTheCustomerCannotAdmit(t *testing.T) {
	unbound := remote.ImagePin{Name: "unbound", Digest: bytes.Repeat([]byte{0x66}, refvalues.DigestSize)}
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, f *admitFixture)
		want   string
	}{
		{"a cluster DNS address in the pod range, outside the Service range", func(t *testing.T, f *admitFixture) {
			doc := f.doc
			doc.Kubernetes.ClusterDNS = "10.52.0.10"
			f.document = marshalDocument(t, doc)
		}, "must be inside kubernetes.serviceCIDR"},
		{"a Trust Authority pin of another family", func(t *testing.T, f *admitFixture) {
			pins, _ := refvalues.Parse(f.in.TAPin)
			pins.Family = teetypes.FamilyTDX
			f.in.TAPin = formatPins(t, pins.Family, pins.Images...)
		}, "ta.measurements pins a sev-snp Trust Authority and --ta-pin a tdx one"},
		{"another Trust Authority pin", func(t *testing.T, f *admitFixture) {
			f.in.TAPin = []byte(testTAPin(t, taConfig(t, "192.168.0.0/16")))
		}, "pins another Trust Authority than --ta-pin"},
		{"a worker image bound already", func(t *testing.T, f *admitFixture) {
			pin := remote.ImagePin{Name: "worker", Digest: workerDigest, Anchor: []byte(publicKeyPEM(t))}
			f.in.WorkerImage = formatPins(t, f.family, pin)
		}, "binds a launch already"},
		{"a set in force with an unbound entry", func(t *testing.T, f *admitFixture) {
			f.in.Nodes = formatPins(t, f.family, unbound)
		}, `entry "unbound" binds no launch`},
		{"a set in force of another family", func(t *testing.T, f *admitFixture) {
			pin := unbound
			pin.Anchor = []byte(publicKeyPEM(t))
			f.in.Nodes = formatPins(t, teetypes.FamilyTDX, pin)
		}, "--worker-image pins a sev-snp image and --nodes tdx ones"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdmitFixture(t, teetypes.FamilySNP)
			tc.change(t, &f)
			if _, err := Admit(bytes.NewReader(f.document), f.in); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error naming %q", err, tc.want)
			}
		})
	}
}

// Diff matches on the launch binding too, so a pin of the same Trust Authority image bound
// to another configuration is another Trust Authority.
func TestAdmitRefusesATAPinBoundToAnotherConfiguration(t *testing.T) {
	f := newAdmitFixture(t, teetypes.FamilySNP)
	pins, _ := refvalues.Parse(f.in.TAPin)
	otherConfiguration := []byte(taConfig(t, "192.168.0.0/16"))
	for i := range pins.Images {
		pins.Images[i].LaunchFile = otherConfiguration
	}
	f.in.TAPin = formatPins(t, pins.Family, pins.Images...)
	if _, err := Admit(bytes.NewReader(f.document), f.in); err == nil || !strings.Contains(err.Error(), "pins another Trust Authority") {
		t.Fatalf("got %v, want the pin bound to another configuration refused", err)
	}
}

func TestAdmitComparesTAPinsByWhatTheyPin(t *testing.T) {
	f := newAdmitFixture(t, teetypes.FamilySNP)
	var compact bytes.Buffer
	if err := json.Compact(&compact, f.in.TAPin); err != nil {
		t.Fatal(err)
	}
	f.in.TAPin = compact.Bytes()
	if _, err := Admit(bytes.NewReader(f.document), f.in); err != nil {
		t.Fatalf("a pin written another way was refused: %v", err)
	}
}

// A second document for the same image, such as one naming a new API server
// CA, is admitted beside the first.
func TestAdmitKeepsTheEntriesInForce(t *testing.T) {
	f := newAdmitFixture(t, teetypes.FamilyTDX)
	first := admitted(t, f, f.document)
	rotated := f.doc
	rotated.Kubernetes.CACertificate = selfSigned(t, caTemplate())
	f.in.Nodes = first.Nodes
	second := admitted(t, f, marshalDocument(t, rotated))

	before, _ := refvalues.Parse(first.Nodes)
	after, _ := refvalues.Parse(second.Nodes)
	missing, extra := refvalues.Diff(before, after)
	const server, workerUnderEachDocument = 1, 2
	if len(missing) != 0 || len(extra) != 1 || len(after.Images) != server+workerUnderEachDocument {
		t.Fatalf("admitting a second document dropped %d entries and added %d to %d, want none dropped and one added", len(missing), len(extra), len(after.Images))
	}
}

// The set in force counts by what it admits, whatever its entries are named.
func TestAdmitAddsNothingToASetThatAdmitsTheDocument(t *testing.T) {
	for _, name := range []string{"", "renamed"} {
		f := newAdmitFixture(t, teetypes.FamilyTDX)
		first := admitted(t, f, f.document)
		held, _ := refvalues.Parse(first.Nodes)
		if name != "" {
			held.Images[len(held.Images)-1].Name = name
		}
		f.in.Nodes = formatPins(t, held.Family, held.Images...)
		again := admitted(t, f, f.document)
		if first.InForce() || !again.InForce() || !bytes.Equal(again.Nodes, f.in.Nodes) {
			t.Errorf("name %q: InForce is %v then %v, and the set went from\n%s\nto\n%s", name, first.InForce(), again.InForce(), f.in.Nodes, again.Nodes)
		}
	}
}

// A new worker image launched with an admitted document, as after an upgrade
// that leaves the document as it was, is admitted beside the old image. Here
// the two differ only in a register, which a TDX image's digest leaves out.
func TestAdmitAddsAnotherImageWithAnAdmittedDocument(t *testing.T) {
	f := newAdmitFixture(t, teetypes.FamilyTDX)
	name := "worker-" + hex.EncodeToString(independentDigest(f.family, f.document)[:6])
	old, _ := refvalues.Parse(f.in.WorkerImage)
	wantNames := []string{"server", name}
	f.in.Nodes = admitted(t, f, f.document).Nodes
	for i, next := range []string{name + "-2", name + "-3"} {
		upgraded := old.Images[0]
		upgraded.Registers = maps.Clone(upgraded.Registers)
		upgraded.Registers[2] = bytes.Repeat([]byte{byte(0xa0 + i)}, len(upgraded.Registers[2]))
		// The image in force is passed too, and is not added again.
		held := old.Images[0]
		held.Name = "held"
		f.in.WorkerImage = formatPins(t, f.family, held, upgraded)
		a := admitted(t, f, f.document)
		f.in.Nodes = a.Nodes
		wantNames = append(wantNames, next)
		set, _ := refvalues.Parse(a.Nodes)
		var names []string
		for _, pin := range set.Images {
			names = append(names, pin.Name)
		}
		if last := set.Images[len(set.Images)-1]; !slices.Equal(names, wantNames) || !bytes.Equal(last.Registers[2], upgraded.Registers[2]) {
			t.Fatalf("the set holds %v, want %v, the last with the new image's register", names, wantNames)
		}
	}
}

func TestAdmitWritesTheSchemaThatReadsLaunchFileDigests(t *testing.T) {
	f := newAdmitFixture(t, teetypes.FamilySNP)
	schema := func(document []byte) string {
		var declared struct {
			SchemaVersion string `json:"schema_version"`
		}
		if err := json.Unmarshal(document, &declared); err != nil {
			t.Fatal(err)
		}
		return declared.SchemaVersion
	}
	if got := schema(f.in.Nodes); got != "1" {
		t.Fatalf("the set in force declares schema %q, want a schema 1 set", got)
	}
	if got := schema(admitted(t, f, f.document).Nodes); got != "2" {
		t.Fatalf("the admitted set declares schema %q, want 2", got)
	}
}

// A nodes entry carries the set Admit returned byte for byte, and the chain
// takes it.
func TestANodesEntryCarriesTheAdmittedSetByteForByte(t *testing.T) {
	f := newAdmitFixture(t, teetypes.FamilyTDX)
	a := admitted(t, f, f.document)
	if err := cdschain.CheckNodes(a.Nodes); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(cdschain.Nodes{Nodes: string(a.Nodes)})
	if err != nil {
		t.Fatal(err)
	}
	var read cdschain.Nodes
	if err := cdschain.DecodeStrict(payload, &read); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal([]byte(read.Nodes), a.Nodes) {
		t.Fatalf("the entry carries\n%s\nnot what Admit returned\n%s", read.Nodes, a.Nodes)
	}
}

// evidence is a verified report of the worker image with these registers,
// launched with document, its NRI plugin having extended RTMR[3] on TDX.
func evidence(family teetypes.Family, document []byte, rtmrs map[int][]byte, extended ...string) (remote.VerifyResponse, teetypes.PlatformType) {
	claims := teetypes.Claims{LaunchDigest: hex.EncodeToString(workerDigest)}
	platform := teetypes.PlatformSNP
	if family == teetypes.FamilyTDX {
		platform = teetypes.PlatformTDX
		launched := sha512.Sum384(document)
		rtmr3 := runtimemeasure.FromDigestsSeeded(runtimemeasure.Extend(runtimemeasure.Zero, launched), extended)
		claims.PlatformData = map[string]any{
			"rtmr_1": hex.EncodeToString(rtmrs[1]),
			"rtmr_2": hex.EncodeToString(rtmrs[2]),
			"rtmr_3": hex.EncodeToString(rtmr3[:]),
		}
	} else {
		hostData := sha256.Sum256(document)
		claims.InitData = hostData[:]
	}
	return remote.VerifyResponse{Result: teetypes.VerificationResult{SignatureValid: true, Platform: platform, Claims: claims}}, platform
}

func enforce(t *testing.T, a Admission, resp remote.VerifyResponse, platform teetypes.PlatformType, claimed ...string) error {
	t.Helper()
	pins, err := refvalues.Parse(a.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	return armtls.EnforceImages(resp, pins.Images, platform, claimed)
}

func TestAdmittedEntriesAdmitTheWorkerImageWithThatDocumentOnly(t *testing.T) {
	for _, family := range workerFamilies {
		t.Run(string(family), func(t *testing.T) {
			f := newAdmitFixture(t, family)
			a := admitted(t, f, f.document)
			resp, platform := evidence(family, f.document, workerRTMRs)
			if err := enforce(t, a, resp, platform); err != nil {
				t.Fatalf("the worker launched with the admitted document was refused: %v", err)
			}
			for name, change := range map[string]func(*Document){
				"CA":                      func(d *Document) { d.Kubernetes.CACertificate = selfSigned(t, caTemplate()) },
				"Trust Authority address": func(d *Document) { d.TA.Address = "ta2.acme.example:8443" },
				"pod range":               func(d *Document) { d.Kubernetes.PodCIDR = "10.54.0.0/16" },
			} {
				doc := f.doc
				change(&doc)
				other := marshalDocument(t, doc)
				if _, err := Parse(other); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				resp, platform := evidence(family, other, workerRTMRs)
				if err := enforce(t, a, resp, platform); err == nil {
					t.Errorf("a worker launched with the document's %s changed was admitted", name)
				}
			}
		})
	}
}

func TestAdmittedEntriesHoldTheWorkerImagesRegisters(t *testing.T) {
	f := newAdmitFixture(t, teetypes.FamilyTDX)
	a := admitted(t, f, f.document)
	for _, register := range []int{1, 2} {
		rtmrs := map[int][]byte{1: workerRTMRs[1], 2: workerRTMRs[2]}
		rtmrs[register] = bytes.Repeat([]byte{0x99}, refvalues.DigestSize)
		resp, platform := evidence(f.family, f.document, rtmrs)
		if err := enforce(t, a, resp, platform); err == nil {
			t.Errorf("a worker of another RTMR[%d] launched with the admitted document was admitted", register)
		}
	}
}

func TestAdmittedEntriesAcceptTheWorkersRuntimeLog(t *testing.T) {
	f := newAdmitFixture(t, teetypes.FamilyTDX)
	a := admitted(t, f, f.document)
	policy := "sha256:" + strings.Repeat("ab", 32)
	resp, platform := evidence(f.family, f.document, workerRTMRs, policy)
	if err := enforce(t, a, resp, platform, policy); err != nil {
		t.Fatalf("a worker whose NRI plugin extended a policy was refused: %v", err)
	}
	if err := enforce(t, a, resp, platform); err == nil {
		t.Fatal("a worker hiding its runtime log was admitted")
	}
}

func TestAdmitFromTypedEmptySet(t *testing.T) {
	for _, family := range workerFamilies {
		f := newAdmitFixture(t, family)
		empty, err := refvalues.Render(refvalues.ReferenceValues{Family: family})
		if err != nil {
			t.Fatal(err)
		}
		f.in.Nodes = empty
		a := admitted(t, f, f.document)
		resp, platform := evidence(family, f.document, workerRTMRs)
		if err := enforce(t, a, resp, platform); err != nil {
			t.Fatalf("first %s worker rejected: %v", family, err)
		}
		other := teetypes.FamilySNP
		if family == other {
			other = teetypes.FamilyTDX
		}
		f.in.Nodes, err = refvalues.Render(refvalues.ReferenceValues{Family: other})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Admit(bytes.NewReader(f.document), f.in); err == nil {
			t.Fatal("empty set silently changed TEE family")
		}
		f.in.Nodes = nil
		if _, err := Admit(bytes.NewReader(f.document), f.in); err == nil {
			t.Fatal("omitted set inferred a TEE family")
		}
	}
}

// The person accepting a worker sees each mirror and the CA it trusts.
func TestAdmitPrintsTheRegistryMirrors(t *testing.T) {
	f := newAdmitFixture(t, teetypes.FamilyTDX)
	f.doc.RegistryMirrors = []registrymirror.Mirror{
		{Registry: "ghcr.io", Endpoint: "https://10.0.0.10:5000/v2/ghcr.io", CACertificate: f.doc.Kubernetes.CACertificate},
		{Registry: "docker.io", Endpoint: "https://mirror.example:443"},
	}
	f.document = marshalDocument(t, f.doc)
	var report bytes.Buffer
	if err := admitted(t, f, f.document).Report(&report); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(f.doc.Kubernetes.CACertificate))
	sum := sha256.Sum256(block.Bytes)
	want := "registry mirrors              ghcr.io -> https://10.0.0.10:5000/v2/ghcr.io (CA SHA-256 " +
		hex.EncodeToString(sum[:]) + "); docker.io -> https://mirror.example:443\n"
	if !strings.Contains(report.String(), want) {
		t.Fatalf("report lacks %q:\n%s", want, report.String())
	}
}

// The person accepting a worker sees where its image cache lives.
func TestAdmitPrintsTheImageCache(t *testing.T) {
	for _, tc := range []struct {
		disk bool
		want string
	}{
		{false, "image cache                   guest memory\n"},
		{true, "image cache                   host disk, encrypted without integrity protection\n"},
	} {
		f := newAdmitFixture(t, teetypes.FamilyTDX)
		f.doc.ImageCacheDisk = tc.disk
		f.document = marshalDocument(t, f.doc)
		var report bytes.Buffer
		if err := admitted(t, f, f.document).Report(&report); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(report.String(), tc.want) {
			t.Errorf("imageCacheDisk %v: report lacks %q:\n%s", tc.disk, tc.want, report.String())
		}
	}
}

// The person accepting a worker sees which GPU models it may boot with, each
// quoted in ASCII so no byte of a model is hidden.
func TestAdmitPrintsTheNVIDIAGPUModels(t *testing.T) {
	for _, tc := range []struct {
		name   string
		models *[]string
		want   string
	}{
		{"omitted", nil, "not set: the image's GPU checks apply"},
		{"empty", gpuModels(), "none: refuses any NVIDIA device"},
		{"raw strings", gpuModels("GH100 A01 GSP BROM", "GB100\nA01 Ü\u202e"), `"GH100 A01 GSP BROM", "GB100\nA01 \u00dc\u202e"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdmitFixture(t, teetypes.FamilySNP)
			f.doc.NVIDIAGPUModels = tc.models
			f.document = marshalDocument(t, f.doc)
			var report strings.Builder
			if err := admitted(t, f, f.document).Report(&report); err != nil {
				t.Fatal(err)
			}
			if want := "NVIDIA GPU models             " + tc.want + "\n"; !strings.Contains(report.String(), want) {
				t.Fatalf("report lacks %q:\n%s", want, report.String())
			}
		})
	}
}
