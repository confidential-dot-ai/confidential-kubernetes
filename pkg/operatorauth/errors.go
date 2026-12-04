package operatorauth

import "errors"

// ErrTokenReused refuses an operator token that already authorized a request.
// Trust Authority answers it with 409.
var ErrTokenReused = errors.New("operator token already used")

// ErrTokenBeforeStart refuses an operator token that a store without
// persistence cannot tell apart from one spent before Trust Authority started.
var ErrTokenBeforeStart = errors.New("operator token issued too early: a Trust Authority without a persistent allowlist store (--allowlist-persistent) takes only tokens minted --jwt-clock-skew (30s by default) after its start; retry with a fresh one")

// ErrTokenNotRecorded refuses a verified operator token that Trust Authority could not
// record as spent. Trust Authority answers it with 503.
var ErrTokenNotRecorded = errors.New("operator token could not be recorded as spent")

// ErrTokenOtherInstance refuses an operator token whose aud claim does not
// name the Trust Authority instance checking it. Trust Authority answers it
// with 401 and names its instance in InstanceHeader.
var ErrTokenOtherInstance = errors.New("operator token is not for this Trust Authority instance: sign it for the instance named in the " + InstanceHeader + " response header (a c8s CLI older than the Trust Authority does not)")
