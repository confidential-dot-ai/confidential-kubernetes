package generation

import (
	"bytes"
	"strings"
	"testing"

	"github.com/google/go-tdx-guest/pcs"
)

func TestRIMIDAlignment(t *testing.T) {
	maxID := strings.Repeat("a", maxRIMIDLength)
	for name, url := range map[string]string{
		"128-byte RIM id": nvidiaRIMs + maxID,
		"dotted RIM id":   nvidiaRIMs + "a.b",
	} {
		file := fileOf(t, adding(unsignedObject(url)))
		if _, err := Parse([]byte(file)); err != nil {
			t.Errorf("refused %s: %v", name, err)
		}
	}
	for name, id := range map[string]string{
		"129-byte RIM id": strings.Repeat("a", maxRIMIDLength+1),
		"dot RIM id":      ".",
		"dot-dot RIM id":  "..",
	} {
		file := fileOf(t, adding(unsignedObject(nvidiaRIMs+id)))
		if _, err := Parse([]byte(file)); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestNewNVIDIAObject(t *testing.T) {
	for _, address := range []string{rimURL, statusURL} {
		body := []byte("vendor-bytes")
		obj, err := NewNVIDIAObject(address, body)
		if err != nil {
			t.Fatalf("NewNVIDIAObject(%s): %v", address, err)
		}
		if obj.URL != address || !bytes.Equal(obj.Body, body) || obj.IssuerChain != "" {
			t.Fatalf("NewNVIDIAObject(%s) = %+v", address, obj)
		}
	}
	for name, tc := range map[string]struct {
		address string
		body    []byte
	}{
		"empty body":            {address: rimURL, body: nil},
		"Intel TCB Info":        {address: tcbInfoURL, body: []byte("{}")},
		"Intel QE Identity":     {address: pcs.QeIdentityURL(), body: []byte("{}")},
		"Intel Root CRL":        {address: rootCRLURL, body: []byte{0x30}},
		"unrelated host":        {address: "https://example.com/rim", body: []byte("{}")},
		"dot-dot RIM id":        {address: nvidiaRIMs + "..", body: []byte("{}")},
		"overlong RIM id":       {address: nvidiaRIMs + strings.Repeat("a", maxRIMIDLength+1), body: []byte("{}")},
		"uppercase status hash": {address: nvidiaStatuses + strings.ToUpper(certificateID), body: []byte{0x30}},
		"short status hash":     {address: nvidiaStatuses + certificateID[1:], body: []byte{0x30}},
	} {
		if _, err := NewNVIDIAObject(tc.address, tc.body); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}
