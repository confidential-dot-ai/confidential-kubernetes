package types

// Stable HTTP error codes returned in the C8s error-envelope shape. Clients
// parse these wire-format identifiers; don't rename without a migration plan.
const (
	ErrorCodeInvalidRequest            = "invalid_request"
	ErrorCodeInvalidChallenge          = "invalid_challenge"
	ErrorCodeInvalidCSR                = "invalid_csr"
	ErrorCodeVerificationFailed        = "verification_failed"
	ErrorCodeMeasurementDenied         = "measurement_denied"
	ErrorCodeKeyBinding                = "key_binding"
	ErrorCodeCSRDenied                 = "csr_denied"
	ErrorCodeSignFailed                = "sign_failed"
	ErrorCodeTimeout                   = "timeout"
	ErrorCodeAttestationApiUnreachable = "attestation_api_unreachable"
	ErrorCodeChannelError              = "channel_error"
	ErrorCodeInternal                  = "internal"
	ErrorCodeAttestationUnavailable    = "attestation_unavailable"
	ErrorCodeBindingUnavailable        = "binding_unavailable"
	// ErrorCodeTooManyRequests: the caller holds as many sessions as one
	// client may. Retrying once the sessions it holds expire succeeds.
	ErrorCodeTooManyRequests = "too_many_requests"
	// ErrorCodeTunnelBusy: the router's tunnel budget, this client address's
	// share of it or its concurrent tunnel requests cannot cover another
	// request, or the request IDs remembered for the session, its client or
	// the replica are at their bound, or the replica that owns the session
	// cannot be reached or is not yet known (503). Back off and retry.
	ErrorCodeTunnelBusy = "tunnel_busy"
	// ErrorCodeRequestReplayed: a sealed refusal (400) of a tunnel request
	// whose request ID the session accepted before. An earlier copy was
	// accepted and its response is lost.
	ErrorCodeRequestReplayed = "request_replayed"
	// ErrorCodeRequestExpired: a sealed refusal (400) of a tunnel request
	// whose timestamp trails the newest accepted one by the whole replay
	// window. It says nothing about an earlier copy.
	ErrorCodeRequestExpired = "request_expired"
	// ErrorCodeClockSkew: a sealed refusal (400) of a tunnel request stamped
	// too far ahead of the service clock, which the refusal's time member
	// gives.
	ErrorCodeClockSkew = "clock_skew"
	// ErrorCodeRelayFailed: the replica that received a tunnel request lost
	// the connection to the replica that owns its session after it began
	// sending the request and before the response head arrived (502). The
	// request may have run: seal it again only if repeating it is safe.
	ErrorCodeRelayFailed = "relay_failed"
	// ErrorCodeExternalTLS: attest-lb was requested on a front door whose
	// serving credential was generated outside the TEE (an operator-supplied
	// WebPKI Secret), so there is no TEE-held serving key to bind; that
	// deployment shape is attest-pq-only.
	ErrorCodeExternalTLS = "external_tls"
	// ErrorCodeServingLeafRejected: attest-lb refuses (503) a serving leaf
	// that loads but cannot be bound: an acme leaf outside its validity
	// window, or a leaf served with a chain that has expired (tls.crt for
	// ta, --serving-cert-file for acme). An unreadable or unparsable serving
	// file, and in ta mode a mesh leaf or CA outside its validity window or
	// a tls.crt chain block nginx cannot load, get
	// ErrorCodeBindingUnavailable.
	ErrorCodeServingLeafRejected = "serving_leaf_rejected"
	// ErrorCodeSecretHolderQuota: the caller is at --secrets-max-paths-per-workload.
	ErrorCodeSecretHolderQuota = "secret_holder_quota"
	// ErrorCodeSecretStoreFull: the store is at --secrets-max-paths.
	ErrorCodeSecretStoreFull = "secret_store_full"
	// ErrorCodeRoutesUnavailable: no route manifest is applied yet, so the
	// automated ingress service refuses attested sessions (route policy A2).
	// A retry succeeds after the operator writes a manifest and the router
	// fetches it.
	ErrorCodeRoutesUnavailable = "routes_unavailable"
	// ErrorCodeRoutesStale: the applied route manifest is stale, so the
	// automated ingress service refuses new attested sessions (route policy
	// F2).
	ErrorCodeRoutesStale = "routes_stale"
	// ErrorCodeRouteDigestChanged: a manifest other than the one the request
	// holds to is applied. An attest-lb client attests again, as does the
	// client of a strict attest-pq session, which the refusal ends. The holder
	// of a following attest-pq session verifies the applied digest and names
	// it on the same session.
	ErrorCodeRouteDigestChanged = "route_digest_changed"
	// ErrorCodeRouterDigestChanged: the router's mesh leaf renewed under
	// another allowlist digest than the request holds to, or while the
	// request was reaching a workload. An attest-lb client attests again, as
	// does the client of a strict attest-pq session, which the refusal ends.
	// The holder of a following attest-pq session verifies the digest in the
	// refusal's leaf and names it on the same session. A request outside an
	// attested session can retry.
	ErrorCodeRouterDigestChanged = "router_digest_changed"
	// ErrorCodeSessionsBusy: the router holds as many attest-lb bindings as
	// it may, for this client or in all. Retry shortly.
	ErrorCodeSessionsBusy = "sessions_busy"
	// ErrorCodeBindingExpired: the attest-lb binding of this connection lapsed
	// before the request. Attest again.
	ErrorCodeBindingExpired = "binding_expired"
	// ErrorCodeSecretRefused: Trust Authority or the KMS it brokers to refused a pod
	// secret release.
	ErrorCodeSecretRefused = "secret_refused"
	// ErrorCodeKMSUnavailable: the KMS a pod secret release is brokered to
	// did not answer usefully. Retry.
	ErrorCodeKMSUnavailable = "kms_unavailable"
	// ErrorCodeBackendUnavailable: the router got no connection to the
	// route's backend: the dial or handshake failed on the network, or none
	// was free within the wait. Nothing reached the backend. Retry after the
	// response's Retry-After.
	ErrorCodeBackendUnavailable = "backend_unavailable"
)

// ErrorResponse is the body a C8s service returns with a non-2xx status: one
// of the codes above plus a human-readable message.
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}
