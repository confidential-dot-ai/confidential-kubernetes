package generation

import (
	"bytes"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/pcs"
)

const (
	issuerChainPEM = "-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n"
	nvidiaRIMs     = "https://rim.attestation.nvidia.com/v1/rim/"
	nvidiaStatuses = "https://ocsp.ndis.nvidia.com#cert-id="
	certificateID  = "09f4f868e5cf384c098ff855dedc628b168e725d44214fa9f8d01beec251c2d9"
	rimURL         = nvidiaRIMs + "NV_GPU_CC_DRIVER_GB100_595.71.05"
	statusURL      = nvidiaStatuses + certificateID
)

var tcbInfoURL = pcs.TcbInfoURL("00a06d080000")

func signedObject(address string) Object {
	return Object{URL: address, Body: []byte("{}"), IssuerChain: issuerChainPEM}
}

func unsignedObject(address string) Object {
	return Object{URL: address, Body: []byte{0x30, 0x00}}
}

// validGeneration holds Intel's four objects, an NVIDIA RIM and an NVIDIA certificate status.
func validGeneration() Generation {
	return Generation{
		PreparedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		Objects: []Object{
			signedObject(tcbInfoURL),
			signedObject(pcs.QeIdentityURL()),
			signedObject(pcs.PckCrlURL("platform")),
			unsignedObject(rootCRLURL),
			unsignedObject(rimURL),
			unsignedObject(statusURL),
		},
	}
}

// fileOf is the file of the valid generation after change.
func fileOf(t *testing.T, change func(*Generation)) string {
	t.Helper()
	g := validGeneration()
	change(&g)
	file, err := g.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return string(file)
}

func adding(objects ...Object) func(*Generation) {
	return func(g *Generation) { g.Objects = append(g.Objects, objects...) }
}

func removing(t *testing.T, address string) func(*Generation) {
	return func(g *Generation) {
		i := indexOf(t, g, address)
		g.Objects = slices.Delete(g.Objects, i, i+1)
	}
}

func changing(t *testing.T, address string, change func(*Object)) func(*Generation) {
	return func(g *Generation) { change(&g.Objects[indexOf(t, g, address)]) }
}

func indexOf(t *testing.T, g *Generation, address string) int {
	t.Helper()
	i := slices.IndexFunc(g.Objects, func(o Object) bool { return o.URL == address })
	if i < 0 {
		t.Fatalf("the generation holds no object under %s", address)
	}
	return i
}

// replaced is file with old, which it must hold exactly times times, replaced by new.
func replaced(t *testing.T, file, old, new string, times int) string {
	t.Helper()
	if held := strings.Count(file, old); held != times {
		t.Fatalf("%s holds %s %d times, not %d", file, old, held, times)
	}
	return strings.ReplaceAll(file, old, new)
}

func TestGenerationFileRoundTrip(t *testing.T) {
	header := http.Header{pcs.TcbInfoIssuerChainPhrase: {url.QueryEscape(issuerChainPEM)}}
	signed, err := NewIntelObject(tcbInfoURL, header, []byte(`{"tcbInfo":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	rootCRL, err := NewIntelObject(rootCRLURL, nil, []byte{0x30, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	written := validGeneration()
	changing(t, tcbInfoURL, func(o *Object) { *o = signed })(&written)
	changing(t, rootCRLURL, func(o *Object) { *o = rootCRL })(&written)
	file, err := written.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(file), `"prepared_at":"2026-12-01T10:00:00Z"`) {
		t.Fatalf("generation file %s does not carry prepared_at in RFC 3339", file)
	}
	read, err := Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	if !read.PreparedAt.Equal(written.PreparedAt) {
		t.Fatalf("read prepared_at %s, want %s", read.PreparedAt, written.PreparedAt)
	}
	served, body, err := read.Get(tcbInfoURL)
	if err != nil || !bytes.Equal(body, signed.Body) {
		t.Fatalf("Get(%s) = %q, %v", tcbInfoURL, body, err)
	}
	if got := http.Header(served).Get(pcs.TcbInfoIssuerChainPhrase); got != header.Get(pcs.TcbInfoIssuerChainPhrase) {
		t.Fatalf("served issuer chain %q, want the header Intel sent", got)
	}
	served, _, err = read.Get(rootCRLURL)
	if err != nil || len(served) != 0 {
		t.Fatalf("root CRL served with header %v, %v", served, err)
	}
	if _, _, err := read.Get(pcs.PckCrlURL("processor")); err == nil {
		t.Fatal("answered for an object the generation does not hold")
	}
}

func TestParseAccepts(t *testing.T) {
	valid := fileOf(t, func(*Generation) {})
	nullIssuerChains := valid
	for _, unsigned := range []string{rootCRLURL, rimURL, statusURL} {
		nullIssuerChains = replaced(t, nullIssuerChains, `"url":"`+unsigned+`"`, `"url":"`+unsigned+`","issuer_chain":null`, 1)
	}
	for name, file := range map[string]string{
		"Intel's four objects and NVIDIA's": valid,
		"Intel's four objects alone":        fileOf(t, func(g *Generation) { g.Objects = g.Objects[:4] }),
		"the processor CA's PCK CRL": fileOf(t, changing(t, pcs.PckCrlURL("platform"), func(o *Object) {
			o.URL = pcs.PckCrlURL("processor")
		})),
		"several RIMs and certificate statuses": fileOf(t, adding(
			unsignedObject(nvidiaRIMs+"NV_GPU_VBIOS_2B00_96.00.AF.00.01"),
			unsignedObject(nvidiaStatuses+strings.Repeat("0a", 32)),
		)),
		"a RIM id of letters, digits, dots, underscores and hyphens": fileOf(t, adding(unsignedObject(nvidiaRIMs+"gb100-Driver_595.71.05"))),
		"a null issuer_chain on unsigned objects":                    nullIssuerChains,
		"a fractional preparation time":                              replaced(t, valid, `"2026-12-01T10:00:00Z"`, `"2026-12-01T10:00:00.5Z"`, 1),
	} {
		if _, err := Parse([]byte(file)); err != nil {
			t.Errorf("refused a generation with %s: %v", name, err)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	valid := fileOf(t, func(*Generation) {})
	withIssuerChain := func(o *Object) { o.IssuerChain = issuerChainPEM }
	for name, file := range map[string]string{
		"an unknown field":                         replaced(t, valid, `"objects"`, `"expires_at":"2027-01-01T00:00:00Z","objects"`, 1),
		"an unknown object field":                  replaced(t, valid, `"objects":[{`, `"objects":[{"sha256":"00",`, 1),
		"a field repeated in another case":         replaced(t, valid, `"objects"`, `"PREPARED_AT":"2027-12-01T10:00:00Z","objects"`, 1),
		"an object field repeated in another case": replaced(t, valid, `"objects":[{`, `"objects":[{"BODY":"AQ==",`, 1),
		"no preparation time":                      fileOf(t, func(g *Generation) { g.PreparedAt = time.Time{} }),
		"no objects":                               fileOf(t, func(g *Generation) { g.Objects = []Object{} }),
		"no TCB Info":                              fileOf(t, removing(t, tcbInfoURL)),
		"no QE Identity":                           fileOf(t, removing(t, pcs.QeIdentityURL())),
		"no PCK CRL":                               fileOf(t, removing(t, pcs.PckCrlURL("platform"))),
		"no Root CRL":                              fileOf(t, removing(t, rootCRLURL)),
		"a second TCB Info under another FMSPC":    fileOf(t, adding(signedObject(pcs.TcbInfoURL("00906ed50000")))),
		"both PCK CRLs":                            fileOf(t, adding(signedObject(pcs.PckCrlURL("processor")))),
		"an object under another URL":              fileOf(t, adding(unsignedObject("https://example.com/x"))),
		"a plain http URL":                         fileOf(t, adding(unsignedObject(strings.Replace(rimURL, "https:", "http:", 1)))),
		"a TCB Info under an uppercase FMSPC":      fileOf(t, changing(t, tcbInfoURL, func(o *Object) { o.URL = pcs.TcbInfoURL("00A06D080000") })),
		"a TCB Info under a short FMSPC":           fileOf(t, changing(t, tcbInfoURL, func(o *Object) { o.URL = pcs.TcbInfoURL("00a06d0800") })),
		"a PCK CRL not asked for in DER": fileOf(t, changing(t, pcs.PckCrlURL("platform"), func(o *Object) {
			o.URL = strings.TrimSuffix(o.URL, "&encoding=der")
		})),
		"a RIM id that is a path":                        fileOf(t, adding(unsignedObject(nvidiaRIMs+"NV/../x"))),
		"an empty RIM id":                                fileOf(t, adding(unsignedObject(nvidiaRIMs))),
		"a certificate status under an uppercase id":     fileOf(t, adding(unsignedObject(nvidiaStatuses+strings.ToUpper(certificateID)))),
		"a certificate status under a short id":          fileOf(t, adding(unsignedObject(nvidiaStatuses+certificateID[1:]))),
		"a certificate status under another path":        fileOf(t, adding(unsignedObject("https://ocsp.ndis.nvidia.com/#cert-id="+certificateID))),
		"a URL listed twice":                             fileOf(t, adding(unsignedObject(rimURL))),
		"an empty body":                                  fileOf(t, changing(t, rimURL, func(o *Object) { o.Body = nil })),
		"a signed Intel object without its issuer chain": fileOf(t, changing(t, pcs.QeIdentityURL(), func(o *Object) { o.IssuerChain = "" })),
		"an issuer chain on the Root CRL":                fileOf(t, changing(t, rootCRLURL, withIssuerChain)),
		"an issuer chain on an NVIDIA object":            fileOf(t, changing(t, statusURL, withIssuerChain)),
	} {
		if _, err := Parse([]byte(file)); err == nil {
			t.Errorf("accepted a generation with %s", name)
		}
	}
}

func TestParseTakesABodyOnlyAsABase64String(t *testing.T) {
	rimBody := `"url":"` + rimURL + `","body":`
	for body, refusal := range map[string]string{
		`[48,0]`: "body must be a base64 string",
		`null`:   "object " + rimURL + " has no body",
	} {
		file := replaced(t, fileOf(t, func(*Generation) {}), rimBody+`"MAA="`, rimBody+body, 1)
		if _, err := Parse([]byte(file)); err == nil || !strings.Contains(err.Error(), refusal) {
			t.Errorf("parsed a RIM body of %s with error %v, want %q", body, err, refusal)
		}
	}
}

func TestParseHoldsAFileToTheCap(t *testing.T) {
	file := fileOf(t, func(*Generation) {})
	atTheCap := file + strings.Repeat(" ", MaxBytes-len(file))
	if _, err := Parse([]byte(atTheCap)); err != nil {
		t.Fatalf("refused a generation file of %d bytes: %v", len(atTheCap), err)
	}
	if _, err := Parse([]byte(atTheCap + " ")); err == nil {
		t.Fatalf("accepted a generation file of %d bytes", len(atTheCap)+1)
	}
}

func TestNewIntelObjectRefuses(t *testing.T) {
	chain := http.Header{pcs.SgxQeIdentityIssuerChainPhrase: {url.QueryEscape(issuerChainPEM)}}
	for name, tc := range map[string]struct {
		address string
		header  http.Header
	}{
		"a URL outside Intel's collateral": {
			address: "https://api.trustedservices.intel.com/other",
			header:  chain,
		},
		"a signed object without its issuer chain": {
			address: pcs.QeIdentityURL(),
		},
		"an issuer chain sent twice": {
			address: pcs.QeIdentityURL(),
			header:  http.Header{pcs.SgxQeIdentityIssuerChainPhrase: {"a", "b"}},
		},
		"an issuer chain that is not percent-encoded": {
			address: pcs.QeIdentityURL(),
			header:  http.Header{pcs.SgxQeIdentityIssuerChainPhrase: {"%zz"}},
		},
	} {
		if _, err := NewIntelObject(tc.address, tc.header, []byte("body")); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}
