package kataguest

import (
	"bytes"
	"fmt"
	"strings"

	toml "github.com/pelletier/go-toml/v2"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/initdata"
)

// Document assembles the initdata document: the Trust Authority configuration
// and the agent policy, under the digest family's launch binding commits.
//
// INVARIANT: the document returns each input byte for byte when read back,
// and passes the check every reader of a Trust Authority pin applies. Both
// are checked on the assembled bytes, so an input TOML cannot carry is
// refused here and not at launch. The configuration itself is the caller's
// to parse.
func Document(config, policy []byte, family teetypes.Family) ([]byte, error) {
	algorithm := initdata.AlgorithmTDX
	if family == teetypes.FamilySNP {
		algorithm = initdata.AlgorithmSNP
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "version = \"0.1.0\"\nalgorithm = %q\n\n[data]\n", algorithm)
	for _, entry := range []struct {
		name string
		text []byte
	}{{initdata.ConfigFile, config}, {initdata.PolicyFile, policy}} {
		fmt.Fprintf(&out, "%q = %s\n", entry.name, tomlString(string(entry.text)))
	}
	document := out.Bytes()

	var read struct {
		Data map[string]string `toml:"data"`
	}
	if err := toml.Unmarshal(document, &read); err != nil {
		return nil, fmt.Errorf("the configuration or the policy cannot be carried in an initdata document: %w", err)
	}
	if read.Data[initdata.ConfigFile] != string(config) || read.Data[initdata.PolicyFile] != string(policy) {
		return nil, fmt.Errorf("the configuration or the policy does not survive an initdata document byte for byte: is it valid UTF-8?")
	}
	if err := initdata.CheckTrustAuthority(document, family); err != nil {
		return nil, err
	}
	return document, nil
}

// tomlString writes text as a multi-line literal string, which is the text
// itself, or as an escaped basic string where a literal cannot carry it: one
// holding the literal's own terminator or a control character.
func tomlString(text string) string {
	literal := !strings.Contains(text, "'''")
	var basic strings.Builder
	basic.WriteByte('"')
	for _, r := range text {
		switch {
		case r == '"' || r == '\\':
			basic.WriteByte('\\')
			basic.WriteRune(r)
		case r == '\n':
			basic.WriteString(`\n`)
		case r < 0x20 && r != '\t' || r == 0x7f:
			literal = false
			fmt.Fprintf(&basic, `\u%04X`, r)
		default:
			basic.WriteRune(r)
		}
	}
	if literal {
		return "'''\n" + text + "'''"
	}
	return basic.String() + `"`
}
