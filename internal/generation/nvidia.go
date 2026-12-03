package generation

import "fmt"

// NewNVIDIAObject is one NVIDIA RIM or certificate status answer, byte for
// byte, under its canonical generation URL.
func NewNVIDIAObject(address string, body []byte) (Object, error) {
	if kindOf(address) != nvidiaObject {
		return Object{}, fmt.Errorf("%s is not an NVIDIA RIM or certificate status", address)
	}
	if len(body) == 0 {
		return Object{}, fmt.Errorf("object %s has no body", address)
	}
	return Object{
		URL:  address,
		Body: body,
	}, nil
}
