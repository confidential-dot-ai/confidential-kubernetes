// Package attestv2 holds the c8s/attest/v2 request and response that routers
// serve and clients verify.
package attestv2

import (
	"errors"
	"fmt"
	"net/url"
)

// ErrTranscriptMismatch is the spec's ERR_TRANSCRIPT_MISMATCH: a bundle that
// does not answer its request.
var ErrTranscriptMismatch = errors.New("attest bundle does not match the request")

// MaxPQRequestSize bounds a pq request body. Read at most MaxPQRequestSize+1 bytes.
const MaxPQRequestSize = 8 << 10

// Request is LBRequest or PQRequest. Each matches the binding of its own mode.
type Request interface {
	nonce() Token32
	matchBinding(claims BindingClaims, want Expected) error
}

// Expected holds what the client knows besides its request.
type Expected struct {
	// FrontDoorMode is the front-door mode of the verified trust anchor.
	FrontDoorMode string
	// ServingLeafSHA256 is, in lb, the SHA-256 of the TLS leaf the connection presented.
	ServingLeafSHA256 Token32
}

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

// MatchRequest checks that b answers req: the same nonce and mode, the
// front-door mode of want, in lb the serving leaf of want, in pq the same client
// key, and a router key exactly when req asked for one. req and b must be as
// ParseLBQuery, DecodePQRequest and DecodeBundle return them.
func MatchRequest(req Request, want Expected, b Bundle) error {
	if req.nonce() != b.Nonce {
		return fmt.Errorf("%w: nonce", ErrTranscriptMismatch)
	}
	return req.matchBinding(b.Binding.Claims, want)
}

func (r LBRequest) nonce() Token32 { return r.Nonce }
func (r PQRequest) nonce() Token32 { return r.Nonce }

func (LBRequest) matchBinding(claims BindingClaims, want Expected) error {
	lb, ok := claims.(LBBinding)
	switch {
	case !ok:
		return fmt.Errorf("%w: mode", ErrTranscriptMismatch)
	case lb.FrontDoorMode != want.FrontDoorMode:
		return fmt.Errorf("%w: front-door mode", ErrTranscriptMismatch)
	case lb.ServingLeafSHA256 != want.ServingLeafSHA256:
		return fmt.Errorf("%w: serving leaf", ErrTranscriptMismatch)
	}
	return nil
}

func (r PQRequest) matchBinding(claims BindingClaims, want Expected) error {
	pq, ok := claims.(PQBinding)
	switch {
	case !ok:
		return fmt.Errorf("%w: mode", ErrTranscriptMismatch)
	case pq.FrontDoorMode != want.FrontDoorMode:
		return fmt.Errorf("%w: front-door mode", ErrTranscriptMismatch)
	case pq.XWingEK != r.XWingEK:
		return fmt.Errorf("%w: client key", ErrTranscriptMismatch)
	case (pq.RouterKey != nil) != r.WantRouterKey:
		return fmt.Errorf("%w: router key", ErrTranscriptMismatch)
	}
	return nil
}
