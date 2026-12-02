package collateral

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/pcs"

	"github.com/confidential-dot-ai/confidential-kubernetes/internal/generation"
	"github.com/confidential-dot-ai/confidential-kubernetes/internal/readutil"
)

const (
	enrolledQuote   = "../../localverify/testdata/uptodate/quote.bin"
	recordedAnswers = "../../localverify/testdata/uptodate/pcs.json"
)

// Intel's recorded answers verify the enrolled quote on this day.
var recordedDay = time.Date(2026, 10, 16, 0, 0, 0, 0, time.UTC)

// recordedIntel serves Intel's recorded answers for the enrolled quote.
func recordedIntel(t *testing.T) *http.Client {
	t.Helper()
	data, err := os.ReadFile(recordedAnswers)
	if err != nil {
		t.Fatal(err)
	}
	var recorded map[string]struct {
		Header http.Header
		Body   []byte
	}
	if err := json.Unmarshal(data, &recorded); err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			answer, ok := recorded[r.URL.String()]
			if !ok {
				return &http.Response{StatusCode: http.StatusNotFound, Status: "404 Not Found", Body: http.NoBody}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     answer.Header.Clone(),
				Body:       io.NopCloser(bytes.NewReader(answer.Body)),
			}, nil
		}),
	}
}

// clockReading answers each read of the clock with the next of times.
func clockReading(times ...time.Time) func() time.Time {
	return func() time.Time {
		next := times[0]
		times = times[1:]
		return next
	}
}

// prepareOnRecordedDay fetches on the recorded day and stamps the generation with stamp.
func prepareOnRecordedDay(t *testing.T, stamp time.Time, out string) error {
	t.Helper()
	connected := preparation{
		intel: recordedIntel(t),
		now:   clockReading(recordedDay, stamp),
	}
	return connected.run(t.Context(), enrolledQuote, out, io.Discard)
}

func TestPrepareStampsAfterTheLastFetch(t *testing.T) {
	midSecond := recordedDay.Add(300 * time.Millisecond)
	var lastFetch time.Time
	intel := recordedIntel(t)
	connected := preparation{
		intel: &http.Client{
			Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				lastFetch = midSecond
				return intel.Transport.RoundTrip(r)
			}),
		},
		now: func() time.Time { return midSecond },
	}
	out := filepath.Join(t.TempDir(), "generation.json")
	if err := connected.run(t.Context(), enrolledQuote, out, io.Discard); err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	written, err := generation.Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	if !written.PreparedAt.After(lastFetch) {
		t.Fatalf("prepared_at %s is not after the last fetch at %s", written.PreparedAt, lastFetch)
	}
	if written.PreparedAt.Nanosecond() != 0 {
		t.Fatalf("prepared_at %s is not in whole seconds", written.PreparedAt)
	}
	if len(written.Objects) != 4 {
		t.Fatalf("generation holds %d objects, want Intel's four", len(written.Objects))
	}
}

func TestPrepareChecksTheStampedGenerationWithoutNetwork(t *testing.T) {
	intel := recordedIntel(t)
	clockReads := 0
	connected := preparation{
		intel: &http.Client{
			Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				if isStamped := clockReads == 2; isStamped {
					t.Errorf("fetched %s after the generation was stamped", r.URL)
				}
				return intel.Transport.RoundTrip(r)
			}),
		},
		now: func() time.Time {
			clockReads++
			return recordedDay
		},
	}
	out := filepath.Join(t.TempDir(), "generation.json")
	if err := connected.run(t.Context(), enrolledQuote, out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if clockReads != 2 {
		t.Fatalf("the clock was read %d times, want once to fetch and once to stamp", clockReads)
	}
}

func TestPrepareAndCheckPrintTheFilesDigest(t *testing.T) {
	out := filepath.Join(t.TempDir(), "generation.json")
	connected := preparation{
		intel: recordedIntel(t),
		now:   clockReading(recordedDay, recordedDay),
	}
	var prepared, checked bytes.Buffer
	if err := connected.run(t.Context(), enrolledQuote, out, &prepared); err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(file)
	if want := "generation " + hex.EncodeToString(digest[:]) + " prepared at 2026-10-16T00:00:01Z\n"; prepared.String() != want {
		t.Fatalf("prepare printed %q, want %q", prepared.String(), want)
	}
	if err := checkEnrolledQuote(t.Context(), enrolledQuote, out, &checked); err != nil {
		t.Fatal(err)
	}
	if checked.String() != prepared.String() {
		t.Fatalf("check printed %q, prepare printed %q", checked.String(), prepared.String())
	}
}

func TestPrepareWritesNothingUnlessTheGenerationVerifiesAlone(t *testing.T) {
	out := filepath.Join(t.TempDir(), "generation.json")
	pastValidity := recordedDay.AddDate(1, 0, 0)
	err := prepareOnRecordedDay(t, pastValidity, out)
	if err == nil || !strings.Contains(err.Error(), "do not verify the enrolled quote") {
		t.Fatalf("a stamp past the objects' validity: %v", err)
	}
	if _, err := os.Stat(out); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused preparation left %s: %v", out, err)
	}
}

func TestPrepareKeepsAnExistingFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "generation.json")
	if err := os.WriteFile(out, []byte("earlier"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := prepareOnRecordedDay(t, recordedDay, out); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("prepare onto an existing file: %v", err)
	}
}

func isTCBInfo(object generation.Object) bool {
	return strings.HasPrefix(object.URL, pcs.TcbInfoURL(""))
}

func TestCheckReadsNoMoreThanAGenerationMayHold(t *testing.T) {
	oversized := filepath.Join(t.TempDir(), "generation.json")
	if err := os.WriteFile(oversized, make([]byte, generation.MaxBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkEnrolledQuote(t.Context(), enrolledQuote, oversized, io.Discard); !errors.Is(err, readutil.ErrTooLarge) {
		t.Fatalf("check of a file over the cap: %v", err)
	}
}

func TestCheckRefusesAGenerationThatDoesNotVerifyTheQuote(t *testing.T) {
	out := filepath.Join(t.TempDir(), "generation.json")
	if err := prepareOnRecordedDay(t, recordedDay, out); err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*generation.Generation){
		"a preparation time past the objects' validity": func(g *generation.Generation) {
			g.PreparedAt = recordedDay.AddDate(1, 0, 0)
		},
		"no TCB Info": func(g *generation.Generation) {
			g.Objects = slices.DeleteFunc(g.Objects, isTCBInfo)
		},
		"a TCB Info Intel did not sign": func(g *generation.Generation) {
			signed := slices.IndexFunc(g.Objects, isTCBInfo)
			g.Objects[signed].Body = bytes.Replace(g.Objects[signed].Body, []byte(`"tcbEvaluationDataNumber":20`), []byte(`"tcbEvaluationDataNumber":21`), 1)
		},
	} {
		prepared, err := generation.Parse(file)
		if err != nil {
			t.Fatal(err)
		}
		change(prepared)
		changed, err := prepared.Encode()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "changed.json")
		if err := os.WriteFile(path, changed, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkEnrolledQuote(t.Context(), enrolledQuote, path, io.Discard); err == nil {
			t.Errorf("check accepted a generation with %s", name)
		}
	}
}
