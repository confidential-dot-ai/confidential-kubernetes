package canary

import (
	"bytes"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	maxDepth    = 8
	maxExpanded = 16 << 20
)

// ErrBound reports a response that nests or expands beyond what Scan decodes.
var ErrBound = errors.New("response exceeds the scan bound")

var utf8BOM = []byte{0xef, 0xbb, 0xbf}

// decoders each return the layers data holds in their encoding, or none.
var decoders = []struct {
	name   string
	layers func([]byte) ([][]byte, error)
}{
	{name: "json", layers: jsonLayers},
	{name: "pem", layers: pemLayers},
	{name: "der", layers: derLayers},
}

// Hit is a canary found in a response. Path names the decodings, outermost
// first, that reveal it.
type Hit struct {
	Field string
	Path  string
}

type scanner struct {
	canaries []Canary
	expanded int
	found    map[string]string
}

// Scan returns a hit for each canary found in response or in the layers it
// decodes, up to 8 decodings and 16 MiB of decoded layers in total. It returns
// ErrBound beyond either bound, and an error for an empty canary set. With an
// error it also returns the hits found before it stopped.
func Scan(response []byte, canaries []Canary) ([]Hit, error) {
	if err := checkCanaries(canaries); err != nil {
		return nil, err
	}
	s := &scanner{
		canaries: canaries,
		found:    map[string]string{},
	}
	err := s.scanLayer(response, "response", 0)
	return s.hits(), err
}

func checkCanaries(canaries []Canary) error {
	if len(canaries) == 0 {
		return errors.New("no canary to scan for")
	}
	for _, c := range canaries {
		if len(c.forms) == 0 {
			return fmt.Errorf("canary for %s was not made by New", c.Field)
		}
	}
	return nil
}

func (s *scanner) scanLayer(data []byte, path string, depth int) error {
	if err := s.checkBounds(data, path, depth); err != nil {
		return err
	}
	s.match(data, path)
	for _, decoder := range decoders {
		layers, err := decoder.layers(data)
		if err != nil {
			return fmt.Errorf("%s/%s: %w", path, decoder.name, err)
		}
		if err := s.scanLayers(layers, path+"/"+decoder.name, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (s *scanner) scanLayers(layers [][]byte, path string, depth int) error {
	for _, layer := range layers {
		if err := s.scanLayer(layer, path, depth); err != nil {
			return err
		}
	}
	return nil
}

func (s *scanner) checkBounds(data []byte, path string, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%w: %s nests deeper than %d decodings", ErrBound, path, maxDepth)
	}
	s.expanded += len(data)
	if s.expanded > maxExpanded {
		return fmt.Errorf("%w: %s expands beyond %d bytes", ErrBound, path, maxExpanded)
	}
	return nil
}

func (s *scanner) match(data []byte, path string) {
	for _, c := range s.canaries {
		if _, seen := s.found[c.Field]; !seen && c.occursIn(data) {
			s.found[c.Field] = path
		}
	}
}

func (s *scanner) hits() []Hit {
	hits := make([]Hit, 0, len(s.found))
	for field, path := range s.found {
		hits = append(hits, Hit{
			Field: field,
			Path:  path,
		})
	}
	slices.SortFunc(hits, func(a, b Hit) int { return strings.Compare(a.Field, b.Field) })
	return hits
}

// jsonLayers returns every key and string value of data, in document order,
// up to the first byte that is not JSON.
func jsonLayers(data []byte) ([][]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, utf8BOM)))
	decoder.UseNumber()
	var strs [][]byte
	for {
		token, err := decoder.Token()
		if err != nil {
			return strs, nil
		}
		if str, ok := token.(string); ok {
			strs = append(strs, []byte(str))
		}
	}
}

func pemLayers(data []byte) ([][]byte, error) {
	var blocks [][]byte
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		blocks = append(blocks, block.Bytes)
	}
	return blocks, nil
}

// derLayers returns the contents of every primitive value when data is one or
// more DER elements.
func derLayers(data []byte) ([][]byte, error) {
	if contents, ok := appendDERElements(nil, data); ok {
		return contents, nil
	}
	return nil, nil
}

func appendDERElements(contents [][]byte, data []byte) ([][]byte, bool) {
	for len(data) > 0 {
		var value asn1.RawValue
		var err error
		if data, err = asn1.Unmarshal(data, &value); err != nil {
			return contents, false
		}
		if !value.IsCompound {
			contents = append(contents, primitiveContents(value))
			continue
		}
		var ok bool
		if contents, ok = appendDERElements(contents, value.Bytes); !ok {
			return contents, false
		}
	}
	return contents, true
}

// primitiveContents drops the unused-bits octet of a BIT STRING, so an
// encoding inside one decodes.
func primitiveContents(value asn1.RawValue) []byte {
	if value.Class == asn1.ClassUniversal && value.Tag == asn1.TagBitString && len(value.Bytes) > 0 {
		return value.Bytes[1:]
	}
	return value.Bytes
}
