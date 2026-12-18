package overenc

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const (
	hkdfInfoRequestSecret = "c8s-verify/v2/request"
	hkdfInfoRequestKey    = "c8s-verify/v2/c2s"
	hkdfInfoResponseKey   = "c8s-verify/v2/s2c"
	requestAADTag         = "c8s-verify/v2/tunnel-request"
	responseAADTag        = "c8s-verify/v2/tunnel-response"
)

// hkdfInfoFollowingRequestSecret derives a following session's request secret.
// The label, not the transcript, binds the session's kind.
const hkdfInfoFollowingRequestSecret = "c8s-verify/v2/request-follow"

// deriveSessionSecrets derives the request secret under requestInfo, the
// label of the session's kind, and the exporter.
func deriveSessionSecrets(sharedSecret, transcriptHash []byte, requestInfo string) (requestSecret, exporter []byte, err error) {
	if err := checkKeyScheduleInputs(sharedSecret, transcriptHash); err != nil {
		return nil, nil, err
	}
	if requestSecret, err = hkdfKey(sharedSecret, transcriptHash, requestInfo, RequestSecretBytes); err != nil {
		return nil, nil, err
	}
	if exporter, err = hkdfKey(sharedSecret, transcriptHash, hkdfInfoExporter, ExporterBytes); err != nil {
		return nil, nil, err
	}
	return requestSecret, exporter, nil
}

func hkdfKey(secret, salt []byte, info string, size int) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, secret, salt, info, size)
	if err != nil {
		return nil, fmt.Errorf("overenc: HKDF: %w", err)
	}
	return key, nil
}

// requestSalt is request_id || be64(timestamp).
func requestSalt(id RequestID, timestamp uint64) []byte {
	return binary.BigEndian.AppendUint64(append([]byte(nil), id[:]...), timestamp)
}

func requestAEAD(requestSecret []byte, id RequestID, timestamp uint64) (cipher.AEAD, error) {
	key, err := hkdfKey(requestSecret, requestSalt(id, timestamp), hkdfInfoRequestKey, keyBytes)
	if err != nil {
		return nil, err
	}
	return newAEADErasingKey(key)
}

func responseAEAD(requestSecret []byte, id RequestID, timestamp uint64, responseID [responseIDBytes]byte) (cipher.AEAD, error) {
	key, err := hkdfKey(requestSecret, append(requestSalt(id, timestamp), responseID[:]...), hkdfInfoResponseKey, keyBytes)
	if err != nil {
		return nil, err
	}
	return newAEADErasingKey(key)
}

// frameNonce is unique per frame because every request and response has its
// own key.
func frameNonce(frame uint64) []byte {
	return binary.BigEndian.AppendUint64(make([]byte, 4, 12), frame)
}

func requestAAD(sessionID []byte, id RequestID, timestamp uint64) []byte {
	aad := append([]byte(requestAADTag), sessionID...)
	aad = append(aad, id[:]...)
	aad = binary.BigEndian.AppendUint64(aad, timestamp)
	return append(aad, frameFinal)
}

// responseAADPrefix is the response AAD without its trailing final byte.
func responseAADPrefix(sessionID []byte, id RequestID, responseID [responseIDBytes]byte) []byte {
	aad := append([]byte(responseAADTag), sessionID...)
	aad = append(aad, id[:]...)
	return append(aad, responseID[:]...)
}
