// Package attestv2 holds the c8s/attest/v2 request and response that routers
// serve and clients verify.
package attestv2

import (
	"errors"
	"fmt"
	"net/url"
)

// MaxPQRequestSize bounds a pq request body. Read at most MaxPQRequestSize+1 bytes.
const MaxPQRequestSize = 8 << 10

// LBRequest is the query of GET attest with mode lb.
type LBRequest struct {
	Nonce Token32
}

// PQRequest is the body of POST attest. Mode is always pq.
type PQRequest struct {
	Mode          string  `json:"mode"`
	Nonce         Token32 `json:"nonce"`
	XWingEK       XWingEK `json:"xwing_ek"`
	WantRouterKey bool    `json:"want_router_key"`
}

// ParseLBQuery reads an lb request from exactly two parameters: mode=lb and one nonce.
func ParseLBQuery(q url.Values) (LBRequest, error) {
	if len(q) != 2 || len(q["mode"]) != 1 || len(q["nonce"]) != 1 || q.Get("mode") != "lb" {
		return LBRequest{}, errors.New("lb attest query takes mode=lb and one nonce")
	}
	var r LBRequest
	if err := r.Nonce.UnmarshalText([]byte(q.Get("nonce"))); err != nil {
		return LBRequest{}, fmt.Errorf("lb attest query nonce: %w", err)
	}
	return r, nil
}

// DecodePQRequest decodes and structurally checks a pq request body.
// It returns ErrTooLarge over MaxPQRequestSize before parsing.
func DecodePQRequest(raw []byte) (PQRequest, error) {
	r, err := decodeExact[PQRequest](raw, MaxPQRequestSize)
	if err != nil {
		return PQRequest{}, fmt.Errorf("pq attest request: %w", err)
	}
	return r, nil
}

func (r PQRequest) validate() error {
	return require(r.Mode == "pq", "pq attest request needs mode pq")
}
