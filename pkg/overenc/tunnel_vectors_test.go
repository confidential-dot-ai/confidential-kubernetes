package overenc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/types"
)

const tunnelVectorsPath = "testdata/tunnel_v2_vectors.json"

// tunnelVectors pins the session secrets and one request and response of the
// v2 record layer. c8s-verify-js consumes the identical file.
type tunnelVectors struct {
	Description       string        `json:"description"`
	SharedSecret      string        `json:"shared_secret_hex"`
	TranscriptHash    string        `json:"transcript_hash_hex"`
	SessionID         string        `json:"session_id_hex"`
	RequestSecret     string        `json:"request_secret_hex"`
	Exporter          string        `json:"exporter_hex"`
	RequestID         string        `json:"request_id_hex"`
	Timestamp         uint64        `json:"timestamp"`
	RequestKey        string        `json:"request_key_hex"`
	RequestPlaintext  string        `json:"request_plaintext_hex"`
	RequestBody       string        `json:"request_body_hex"`
	ResponseID        string        `json:"response_id_hex"`
	ResponseKey       string        `json:"response_key_hex"`
	ResponseFrames    []frameVector `json:"response_frames"`
	ResponseBody      string        `json:"response_body_hex"`
	ResponseBodyBytes string        `json:"response_body_plaintext_hex"`
}

// frameVector is one response frame: frame_hex is final || be32(len) || ciphertext.
type frameVector struct {
	Final     bool   `json:"final"`
	Plaintext string `json:"plaintext_hex"`
	Frame     string `json:"frame_hex"`
}

// counting returns n bytes counting up from start, so a reversed or shifted
// input shows in the vectors.
func counting(start byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = start + byte(i)
	}
	return out
}

// buildTunnelVectors derives the vectors from fixed inputs; nothing is random.
func buildTunnelVectors(t *testing.T) tunnelVectors {
	t.Helper()
	ss, th, sessionID := counting(0x00, 32), counting(0x20, 48), counting(0x50, SessionIDBytes)
	requestID, responseID := counting(0x60, RequestIDBytes), counting(0x70, responseIDBytes)
	const timestamp = 1767225600 // 2026-01-01T00:00:00Z

	holder, err := NewHolder(ss, th, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	holder.random = bytes.NewReader(requestID)
	holder.now = func() time.Time { return time.Unix(timestamp, 0) }
	server, err := NewServerSession(ss, th, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	server.random = bytes.NewReader(responseID)

	requestPlaintext, err := cbor.Marshal(types.TunnelRequest{
		Method:  "POST",
		Path:    "/v1/chat/completions",
		Headers: []types.HeaderField{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte(`{"stream":true}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	head, err := cbor.Marshal(struct {
		Status  int                 `cbor:"status"`
		Headers []types.HeaderField `cbor:"headers"`
	}{
		Status:  200,
		Headers: []types.HeaderField{{Name: "Content-Type", Value: "text/event-stream"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	event := []byte("data: hello\n\n")

	sealed, err := holder.SealRequest(requestPlaintext)
	if err != nil {
		t.Fatal(err)
	}
	responseWire := respond(t, server, sealed.Body, head, event)
	_, frames := splitFrames(t, responseWire)
	requestKey, err := hkdfKey(holder.requestSecret, requestID, hkdfInfoRequestKey, keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	responseKey, err := hkdfKey(holder.requestSecret, append(bytes.Clone(requestID), responseID...), hkdfInfoResponseKey, keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	plaintexts := [][]byte{head, event, nil}
	frameVectors := make([]frameVector, len(frames))
	for i, frame := range frames {
		frameVectors[i] = frameVector{
			Final:     frame[0] == frameFinal,
			Plaintext: hex.EncodeToString(plaintexts[i]),
			Frame:     hex.EncodeToString(frame),
		}
	}
	return tunnelVectors{
		Description:       "c8s attest-pq record layer v2 golden vector: session secrets, one request, one framed response (head, one body frame, empty final frame). Shared verbatim with c8s-verify-js.",
		SharedSecret:      hex.EncodeToString(ss),
		TranscriptHash:    hex.EncodeToString(th),
		SessionID:         hex.EncodeToString(sessionID),
		RequestSecret:     hex.EncodeToString(holder.requestSecret),
		Exporter:          hex.EncodeToString(holder.exporter),
		RequestID:         hex.EncodeToString(requestID),
		Timestamp:         timestamp,
		RequestKey:        hex.EncodeToString(requestKey),
		RequestPlaintext:  hex.EncodeToString(requestPlaintext),
		RequestBody:       hex.EncodeToString(sealed.Body),
		ResponseID:        hex.EncodeToString(responseID),
		ResponseKey:       hex.EncodeToString(responseKey),
		ResponseFrames:    frameVectors,
		ResponseBody:      hex.EncodeToString(responseWire),
		ResponseBodyBytes: hex.EncodeToString(event),
	}
}

// TestTunnelGoldenVectors pins the v2 wire contract. Run with -update after a
// deliberate contract change, and update the copy in c8s-verify-js.
func TestTunnelGoldenVectors(t *testing.T) {
	built := buildTunnelVectors(t)
	if *update {
		out, err := json.MarshalIndent(built, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tunnelVectorsPath, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(tunnelVectorsPath)
	if err != nil {
		t.Fatalf("read %s (generate with -update): %v", tunnelVectorsPath, err)
	}
	var pinned tunnelVectors
	if err := json.Unmarshal(raw, &pinned); err != nil {
		t.Fatal(err)
	}
	got, _ := json.MarshalIndent(built, "", "  ")
	want, _ := json.MarshalIndent(pinned, "", "  ")
	if !bytes.Equal(got, want) {
		t.Fatalf("derived vectors =\n%s\nwant\n%s", got, want)
	}

	// The pinned wire bytes open with the API alone, as another client would.
	holder, err := NewHolderFromSecret(mustHex(t, pinned.SessionID), mustHex(t, pinned.RequestSecret))
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServerSession(mustHex(t, pinned.SharedSecret), mustHex(t, pinned.TranscriptHash), mustHex(t, pinned.SessionID))
	if err != nil {
		t.Fatal(err)
	}
	req, err := server.OpenRequest(mustHex(t, pinned.RequestBody))
	if err != nil || hex.EncodeToString(req.Plaintext) != pinned.RequestPlaintext || req.Timestamp != pinned.Timestamp {
		t.Fatalf("OpenRequest(pinned) = %x at %d, %v, want %s at %d", req.Plaintext, req.Timestamp, err, pinned.RequestPlaintext, pinned.Timestamp)
	}
	sealed := &SealedRequest{id: req.ID, sessionID: holder.sessionID, requestSecret: holder.requestSecret}
	head, body, err := sealed.OpenResponse(bytes.NewReader(mustHex(t, pinned.ResponseBody)))
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, err := io.ReadAll(body)
	if err != nil || hex.EncodeToString(head) != pinned.ResponseFrames[0].Plaintext || hex.EncodeToString(bodyBytes) != pinned.ResponseBodyBytes {
		t.Fatalf("OpenResponse(pinned) = head %x body %x, %v, want head %s body %s", head, bodyBytes, err, pinned.ResponseFrames[0].Plaintext, pinned.ResponseBodyBytes)
	}
}
