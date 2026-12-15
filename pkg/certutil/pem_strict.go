package certutil

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

const pemBeginMarker = "-----BEGIN "

var errDataOutsidePEM = errors.New("data outside PEM blocks")

// ParsePEMCertificatesStrict parses one or more headerless CERTIFICATE PEM
// blocks surrounded and separated only by spaces, tabs, and line breaks.
func ParsePEMCertificatesStrict(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := bytes.TrimLeft(data, " \t\r\n")
	for len(rest) > 0 {
		block, next, err := decodeLeadingPEMBlock(rest)
		if err != nil {
			return nil, err
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("PEM block %q is not a CERTIFICATE", block.Type)
		}
		if len(block.Headers) != 0 {
			return nil, errors.New("must carry no PEM headers")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", len(certs), err)
		}
		certs = append(certs, cert)
		rest = bytes.TrimLeft(next, " \t\r\n")
	}
	if len(certs) == 0 {
		return nil, errors.New("must hold at least one CERTIFICATE block")
	}
	return certs, nil
}

// DecodePEMBlockStrict decodes a single headerless PEM block of blockType
// surrounded only by blank lines (space, tab, CR, LF), requiring its BEGIN
// marker at column 0 so accepted raw bytes decode under Go's encoding/pem.
func DecodePEMBlockStrict(data []byte, blockType string) (*pem.Block, error) {
	rest := skipBlankLines(data)
	if len(rest) == 0 {
		return nil, errors.New("must hold a PEM block")
	}
	block, next, err := decodeLeadingPEMBlock(rest)
	if errors.Is(err, errDataOutsidePEM) {
		return nil, errors.New("must hold exactly one PEM block with nothing before it")
	}
	if err != nil {
		return nil, err
	}
	if block.Type != blockType {
		return nil, fmt.Errorf("must be a PEM %s block, not %q", blockType, block.Type)
	}
	if len(block.Headers) != 0 {
		return nil, errors.New("must carry no PEM headers")
	}
	if len(skipBlankLines(next)) != 0 {
		return nil, errors.New("must hold exactly one PEM block and nothing after it")
	}
	return block, nil
}

// ParseCertificatePEMStrict parses a single headerless CERTIFICATE PEM block
// surrounded only by blank lines (space, tab, CR, LF), requiring its BEGIN
// marker at column 0.
func ParseCertificatePEMStrict(data []byte) (*x509.Certificate, error) {
	block, err := DecodePEMBlockStrict(data, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse X.509 certificate: %w", err)
	}
	return cert, nil
}

func decodeLeadingPEMBlock(rest []byte) (*pem.Block, []byte, error) {
	if !bytes.HasPrefix(rest, []byte(pemBeginMarker)) {
		return nil, nil, errDataOutsidePEM
	}
	block, next := pem.Decode(rest)
	if block == nil {
		return nil, nil, errors.New("malformed PEM block")
	}
	consumed := rest[:len(rest)-len(next)]
	// pem.Decode skips malformed blocks and returns a later one.
	if bytes.Count(consumed, []byte(pemBeginMarker)) != 1 {
		return nil, nil, errors.New("malformed PEM block")
	}
	return block, next, nil
}

// skipBlankLines removes leading lines containing only space, tab, and CR/LF
// without removing indentation from a non-blank line.
func skipBlankLines(data []byte) []byte {
	for len(data) > 0 {
		lineEnd := bytes.IndexByte(data, '\n')
		if lineEnd < 0 {
			if len(bytes.TrimLeft(data, " \t\r")) == 0 {
				return nil
			}
			return data
		}
		if len(bytes.TrimLeft(data[:lineEnd], " \t\r")) != 0 {
			return data
		}
		data = data[lineEnd+1:]
	}
	return data
}
