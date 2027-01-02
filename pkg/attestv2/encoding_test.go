package attestv2

import (
	"errors"
	"strings"
	"testing"
)

var encodedElements int

// countedElement counts its encodes.
type countedElement struct {
	Kind string `json:"kind"`
}

func (countedElement) MarshalJSON() ([]byte, error) {
	encodedElements++
	return []byte(`{"kind":""}`), nil
}

type countedList []countedElement

func (countedList) validate() error { return nil }

func TestDecodeExactStopsEncodingOnceLongerThanRaw(t *testing.T) {
	const elements = 100000
	raw := []byte("[{}" + strings.Repeat(",{}", elements-1) + "]")
	encodedElements = 0
	if _, err := decodeExact[countedList](raw, len(raw)); !errors.Is(err, errNotExact) {
		t.Fatalf("decodeExact = %v, want errNotExact", err)
	}
	if encodedElements > elements/2 {
		t.Fatalf("encoded %d of %d elements, want the encode to stop near len(raw)", encodedElements, elements)
	}
}
