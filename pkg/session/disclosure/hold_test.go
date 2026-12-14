package disclosure

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

const testDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

// u opens the escape of a character by its number, in a document.
const u = `\u`

// sample is a value the schema lets a field hold, small enough to mutate.
func sample(rng *rand.Rand, field *Field) any {
	some := func(n int) []byte {
		b := make([]byte, n)
		rng.Read(b)
		return b
	}
	switch field.Kind {
	case KindCode:
		return string(field.Codes[rng.Intn(len(field.Codes))])
	case KindFlag:
		return rng.Intn(2) == 0
	case KindCounter:
		return rng.Int63n(field.Max + 1)
	case KindDigest:
		return testDigest
	case KindPublic:
		if field.Max < 64 {
			return "00806f050000"[:min(12, int(field.Max))]
		}
		if rng.Intn(3) == 0 {
			return "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA\n-----END PUBLIC KEY-----\n"
		}
		return base64.StdEncoding.EncodeToString(some(rng.Intn(40)))
	case KindSealed:
		return base64.StdEncoding.EncodeToString(some(rng.Intn(40)))
	case KindEvidence:
		return map[string]any{
			"platform": string(field.Codes[rng.Intn(len(field.Codes))]),
			"evidence": map[string]any{"quote": base64.StdEncoding.EncodeToString(some(rng.Intn(60))), "parts": []any{1, "two", nil, true, 1.5e3}},
		}
	case KindList:
		items := make([]any, rng.Intn(int(min(field.Max, 3))+1))
		for i := range items {
			items[i] = sample(rng, field.Item)
		}
		return items
	case KindMessage:
		msg, err := message(field.Message)
		if err != nil {
			panic(err)
		}
		return sampleMessage(rng, msg)
	}
	panic("a kind the test does not know: " + string(field.Kind))
}

// sampleMessage is a message with every member the schema lists.
func sampleMessage(rng *rand.Rand, msg *Message) map[string]any {
	said := map[string]any{}
	for i := range msg.Fields {
		said[msg.Fields[i].Name] = sample(rng, &msg.Fields[i])
	}
	return said
}

// around are values at and beyond what a field may hold, of its own kind
// and of every other.
func around(rng *rand.Rand, field *Field) []any {
	values := []any{nil, "", "text", 7, -1, 1.5, true, false, []any{}, []any{"x"}, map[string]any{}, map[string]any{"x": 1}}
	encoded := func(n int64) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }
	switch field.Kind {
	case KindCode:
		code := string(field.Codes[0])
		values = append(values, code, code+"x", strings.ToUpper(code), " "+code, code+"\n", "<"+code+">", "é", "\xff")
	case KindCounter:
		values = append(values, 0, field.Max, field.Max+1, field.Max-1, float64(field.Max), 1e3, 1e21, 0.5, int64(math.MaxInt64), uint64(math.MaxUint64),
			json.Number("-0"), json.Number("0.0"), json.Number("1E2"), json.Number("1e0"), json.Number("-1"), json.Number("9223372036854775808"), "5")
	case KindDigest:
		values = append(values, testDigest, strings.ToUpper(testDigest), testDigest[:len(testDigest)-1], testDigest+"0", "sha512:"+testDigest[7:], strings.Replace(testDigest, "1", "g", 1))
	case KindPublic, KindSealed:
		values = append(values,
			encoded(field.Max), encoded(field.Max+1), encoded(field.Max-1), encoded(0), encoded(1), encoded(2), encoded(3),
			strings.Repeat("-", int(field.Max)), strings.Repeat("-", int(field.Max)+1),
			strings.Repeat("A", int(field.Max)), strings.Repeat("A", int(field.Max)+1), strings.Repeat("A", int(field.Max)+2), strings.Repeat("A", int(field.Max)+3),
			strings.Repeat("é", int(field.Max)/2), strings.Repeat("é", int(field.Max)/2+1),
			strings.Repeat("\n", int(field.Max)+1), strings.Repeat("\n", int(field.Max)),
			"QUJD\nREVG", "QUJD\r\nREVG\r\n", "QQ==", "QQ=", "QQ", "Q", "QUI=", "QUI", "QUJD=", "QQ=\n=", "QQ==QQ==", "=", "====", "QQ==\n", "QQ== ",
			"a\"b", "a\\b", "<&>", string(rune(0x2028)), "\x01", "\x7f", "\xff", "\xed\xa0\x80", "not base64!", "\U0001f600")
	case KindEvidence:
		platform := string(field.Codes[0])
		inner := func(n int) map[string]any { return map[string]any{"quote": strings.Repeat("A", n)} }
		// {"evidence":{"quote":"..."},"platform":"..."} around its bound.
		fixed := len(`{"evidence":{"quote":""},"platform":""}`) + len(platform)
		values = append(values,
			map[string]any{"platform": platform, "evidence": map[string]any{}},
			map[string]any{"platform": platform, "evidence": inner(int(field.Max) - fixed)},
			map[string]any{"platform": platform, "evidence": inner(int(field.Max) - fixed + 1)},
			map[string]any{"platform": platform, "evidence": inner(int(field.Max) - fixed - 1)},
			map[string]any{"platform": platform},
			map[string]any{"evidence": map[string]any{}},
			map[string]any{"platform": "other", "evidence": map[string]any{}},
			map[string]any{"platform": 7, "evidence": map[string]any{}},
			map[string]any{"platform": nil, "evidence": map[string]any{}},
			map[string]any{"platform": platform, "evidence": nil},
			map[string]any{"platform": platform, "evidence": "text"},
			map[string]any{"platform": platform, "evidence": []any{}},
			map[string]any{"platform": platform, "evidence": map[string]any{}, "note": "x"},
			map[string]any{"platform": platform, "evidence": map[string]any{"deep": []any{[]any{map[string]any{"a": []any{nil, 1e-7, "é<"}}}}}},
			map[string]any{"platform": platform, "evidence": json.RawMessage(`{"a":1,"a":2}`)},
		)
	case KindList:
		full := make([]any, field.Max)
		for i := range full {
			full[i] = sample(rng, field.Item)
		}
		values = append(values, full, append(slices.Clone(full), sample(rng, field.Item)), full[:len(full)-1])
		for _, item := range around(rng, field.Item) {
			values = append(values, []any{item}, []any{sample(rng, field.Item), item})
		}
	case KindMessage:
		msg, err := message(field.Message)
		if err != nil {
			panic(err)
		}
		values = append(values, variants(rng, msg, 1)...)
	}
	return values
}

// variants are a message as the schema lets it be said, and every way of
// changing one member of it.
func variants(rng *rand.Rand, msg *Message, depth int) []any {
	whole := sampleMessage(rng, msg)
	out := []any{whole}
	with := func(name string, value any, drop bool) {
		changed := map[string]any{}
		for k, v := range whole {
			changed[k] = v
		}
		if changed[name] = value; drop {
			delete(changed, name)
		}
		out = append(out, changed)
	}
	with("hostname", "x", false)
	with("", 1, false)
	for i := range msg.Fields {
		field := &msg.Fields[i]
		with(field.Name, nil, true)
		with(strings.ToUpper(field.Name), whole[field.Name], false)
		if field.Kind == KindMessage && depth == 0 {
			continue
		}
		for _, value := range around(rng, field) {
			with(field.Name, value, false)
		}
	}
	return out
}

func shown(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return "a value that does not render: " + err.Error()
	}
	if len(raw) > 240 {
		return fmt.Sprintf("%s ... %s (%d bytes)", raw[:160], raw[len(raw)-60:], len(raw))
	}
	return string(raw)
}

// Whatever value the encoder is handed, it takes or refuses as the check it
// replaced does, and writes the same bytes.
func TestEncodeDecidesAsTheReferenceOnValues(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	taken, refused := 0, 0
	for i := range Schema {
		msg := &Schema[i]
		values := append(variants(rng, msg, 2), "text", 7, nil, true, []any{}, []any{sampleMessage(rng, msg)}, json.RawMessage(`{`), make(chan int))
		for _, value := range values {
			want, wantErr := referenceEncode(msg.Name, value)
			got, gotErr := Encode(msg.Name, value)
			switch {
			case (wantErr == nil) != (gotErr == nil):
				t.Errorf("%s: the reference says %v and the encoder %v of %s", msg.Name, wantErr, gotErr, shown(value))
			case wantErr == nil && !bytes.Equal(want, got):
				t.Errorf("%s: the encoder wrote other bytes than the reference for %s", msg.Name, shown(value))
			case wantErr == nil:
				taken++
			default:
				refused++
				if got != nil || len(gotErr.Error()) > 200 {
					t.Errorf("%s: a refusal that carries the value: %d bytes, %q", msg.Name, len(got), gotErr)
				}
			}
		}
	}
	if taken < 500 || refused < 1000 {
		t.Errorf("the values the test made were taken %d times and refused %d: too few of one to say anything", taken, refused)
	}
}

// duplicated reports whether a document names a member twice in one object.
func duplicated(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	// names are the members of each object that is open, nil for a list.
	var names []map[string]bool
	// A name comes where an object is open and no value is due.
	due := false
	for {
		token, err := dec.Token()
		if err != nil {
			return false
		}
		object := len(names) > 0 && names[len(names)-1] != nil
		switch token := token.(type) {
		case json.Delim:
			switch token {
			case '{':
				names = append(names, map[string]bool{})
			case '[':
				names = append(names, nil)
			default:
				names = names[:len(names)-1]
			}
			due = false
		case string:
			if object && !due {
				if names[len(names)-1][token] {
					return true
				}
				names[len(names)-1][token] = true
				due = true
				continue
			}
			due = false
		default:
			due = false
		}
	}
}

// canonical is a document as the encoder writes a value: decoded and
// rendered again.
func canonical(raw []byte) ([]byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	out, err := json.Marshal(tree)
	return out, err == nil
}

// smallestEvidence is the least bound the schema puts on evidence.
var smallestEvidence = func() int {
	least := math.MaxInt
	for i := range Schema {
		for _, field := range Schema[i].Fields {
			if field.Kind == KindEvidence {
				least = min(least, int(field.Max))
			}
		}
	}
	return least
}()

// decidesAsTheReference holds the check of a message's bytes to the check
// it replaced, on one document. In the form the encoder writes, the two
// decide alike. On the bytes as they are, it never takes what the reference
// refuses, and it refuses more only for what it says it does: a member
// named twice, an escape, text that is not UTF-8, evidence over its bound as
// written.
func decidesAsTheReference(t testing.TB, msg *Message, raw []byte) {
	t.Helper()
	held := hold(msg, raw)
	_, reference := referenceEncode(msg.Name, json.RawMessage(raw))
	if held == nil && reference != nil {
		t.Fatalf("%s: the check takes what the reference refuses (%v): %q", msg.Name, reference, raw)
	}
	if canon, ok := canonical(raw); ok {
		if err := hold(msg, canon); (err == nil) != (reference == nil) {
			t.Fatalf("%s: in the form the encoder writes, the check says %v and the reference %v: %q", msg.Name, err, reference, canon)
		}
	} else if held == nil {
		t.Fatalf("%s: the check takes a document the JSON library does not read: %q", msg.Name, raw)
	}
	if held != nil && reference == nil {
		if utf8.Valid(raw) && bytes.IndexByte(raw, '\\') < 0 && !duplicated(raw) && len(raw) <= smallestEvidence {
			t.Fatalf("%s: the check refuses (%v) what the reference takes, for none of its reasons: %q", msg.Name, held, raw)
		}
	}
	if msg.Name != MessageEnd || len(raw) > MaxEnd {
		return
	}
	end, err := ParseEnd(raw)
	want, wantErr := referenceParseEnd(raw)
	if err == nil && wantErr != nil {
		t.Fatalf("a last word is read that the reference does not read (%v): %q", wantErr, raw)
	}
	if err == nil && end.String() != want.String() {
		t.Fatalf("a last word is read as %s and by the reference as %s: %q", end, want, raw)
	}
	if err != nil && wantErr == nil && held == nil {
		t.Fatalf("a last word the check takes is not read (%v): %q", err, raw)
	}
}

// corpus is documents to change: each message as the encoder writes it, and
// the same things written other ways.
func corpus(rng *rand.Rand) (messages []*Message, documents [][]byte) {
	for i := range Schema {
		msg := &Schema[i]
		for n := 0; n < 4; n++ {
			raw, err := json.Marshal(sampleMessage(rng, msg))
			if err != nil {
				panic(err)
			}
			messages, documents = append(messages, msg), append(documents, raw)
			var spaced bytes.Buffer
			if err := json.Indent(&spaced, raw, " ", "\t"); err != nil {
				panic(err)
			}
			messages, documents = append(messages, msg), append(documents, spaced.Bytes())
		}
	}
	by := func(name string) *Message {
		msg, err := message(name)
		if err != nil {
			panic(err)
		}
		return msg
	}
	for _, written := range []struct{ message, document string }{
		{MessageRefusal, `{"error":"busy"}`},
		{MessageRefusal, `{"error":"busy","error":"busy"}`},
		{MessageRefusal, `{"error":"text","error":"busy"}`},
		{MessageRefusal, `{"` + u + `0065rror":"busy"}`},
		{MessageRefusal, `{"error":"bus` + u + `0079"}`},
		{MessageRefusal, ` { "error" : "busy" } `},
		{MessageRefusal, `{"error":null}`},
		{MessageRefusal, `[{"error":"busy"}]`},
		{MessageStep, `{"name":"start","us":0}`},
		{MessageStep, `{"name":"start","us":-0}`},
		{MessageStep, `{"name":"start","us":1e2}`},
		{MessageStep, `{"name":"start","us":3.0}`},
		{MessageStep, `{"name":"start","us":3600000000}`},
		{MessageStep, `{"name":"start","us":3600000001}`},
		{MessageStep, `{"name":"start","us":9223372036854775807}`},
		{MessageStep, `{"name":"start","us":9223372036854775808}`},
		{MessageStep, `{"name":"start","us":123456789012345678901234567890}`},
		{MessageStep, `{"us":1,"name":"start"}`},
		{MessagePlatform, `{"fmspc":"00806f050000","ca":"platform"}`},
		{MessagePlatform, `{"fmspc":"` + u + `0030\n\r\/\"\\\b\f\t","ca":"platform"}`},
		{MessagePlatform, `{"fmspc":"` + u + `d83d` + u + `de00` + u + `d83d","ca":"processor"}`},
		{MessagePlatform, "{\"fmspc\":\"\xff\",\"ca\":\"platform\"}"},
		{MessageSealed, `{"sealed":"taken","answer":"QUJD\nREVG"}`},
		{MessageSealed, `{"sealed":"taken","answer":"QQ=\n="}`},
		{MessageSealed, `{"sealed":"taken","answer":"QQ=="}`},
		{MessageSealed, `{"sealed":"taken","answer":"QQ=x"}`},
		{MessageSealed, `{"sealed":"taken","answer":null}`},
		{MessageEnd, `{"phase":"running","code":"process_ended"}`},
		{MessageEnd, `{"phase":"running","code":"service_exited","status":3}`},
		{MessageEnd, `{"phase":"running","code":"service_killed","signal":9,"memory":true}`},
		{MessageEnd, `{"phase":"boot","code":"boot_failed","status":null,"memory":null}`},
		{MessageEnd, `{"phase":"running","code":"process_ended"}{"phase":"running","code":"process_ended"}`},
		{MessageEnd, `{"phase":"running","code":"process_ended"} x`},
		{MessageEnd, `{"PHASE":"running","code":"process_ended"}`},
		{MessageAttestation, `{"evidence":{"platform":"tdx","evidence":{"a":[1,{"b":"` + u + `00e9\/"}],"a":2}},"phase":"running","launch":"bGF1bmNo","signature":"c2ln","events":[]}`},
		{MessageAttestation, `{"evidence":{"platform":"tdx","platform":"tdx","evidence":{}},"phase":"running","launch":"bGF1bmNo","signature":"c2ln","events":[]}`},
		{MessageAttestation, `{"evidence":{"evidence":{},"platform":"snp"},"phase":"running","launch":"bGF1bmNo","signature":"c2ln","events":["` + testDigest + `"]}`},
	} {
		messages, documents = append(messages, by(written.message)), append(documents, []byte(written.document))
	}
	return messages, documents
}

var pieces = []string{
	`null`, `true`, `false`, `"phase"`, `"error"`, `,"x":1`, `:`, `,`, `{`, `}`, `[`, `]`, `"`, `\`, u + `0041`, u + `d83d` + u + `de00`, u + `d83d`, `\n`, `\"`, `\/`,
	`=`, `==`, ` `, "\n", u + `000a`, "\xff", "é", `0`, `-0`, `1e9`, `0.5`, `99999999999999999999`, `"busy"`, `"running"`, `"tdx"`, `{"platform":"tdx","evidence":{}}`,
}

// change makes a document into another, a little off.
func change(rng *rand.Rand, raw []byte, documents [][]byte) []byte {
	out := slices.Clone(raw)
	for n := rng.Intn(3) + 1; n > 0; n-- {
		at := 0
		if len(out) > 0 {
			at = rng.Intn(len(out) + 1)
		}
		span := min(rng.Intn(9), len(out)-at)
		switch rng.Intn(7) {
		case 0:
			if at < len(out) {
				out[at] = byte(rng.Intn(256))
			}
		case 1:
			out = slices.Delete(out, at, at+span)
		case 2:
			out = slices.Insert(out, at, []byte(pieces[rng.Intn(len(pieces))])...)
		case 3:
			out = slices.Insert(out, at, slices.Clone(out[at:at+span])...)
		case 4:
			other := documents[rng.Intn(len(documents))]
			out = append(out[:at:at], other[rng.Intn(len(other)+1):]...)
		case 5:
			// A member said twice: what follows a comma, once more.
			if comma := bytes.IndexByte(out[at:], ','); comma >= 0 {
				rest := slices.Clone(out[at+comma:])
				if next := bytes.IndexByte(rest[1:], ','); next >= 0 {
					out = slices.Insert(out, at+comma, rest[:next+1]...)
				}
			}
		default:
			if at < len(out) {
				out[at] = pieces[rng.Intn(len(pieces))][0]
			}
		}
	}
	return out
}

// Whatever bytes the check is handed, it decides as the check it replaced
// but for what it refuses on purpose.
func TestHoldDecidesAsTheReferenceOnBytes(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	messages, documents := corpus(rng)
	for i, raw := range documents {
		decidesAsTheReference(t, messages[i], raw)
	}
	rounds := 150000
	if testing.Short() {
		rounds = 15000
	}
	taken := 0
	for n := 0; n < rounds; n++ {
		i := rng.Intn(len(documents))
		msg, raw := messages[i], change(rng, documents[i], documents)
		if rng.Intn(16) == 0 {
			msg = &Schema[rng.Intn(len(Schema))]
		}
		decidesAsTheReference(t, msg, raw)
		if hold(msg, raw) == nil {
			taken++
		}
	}
	if taken < rounds/100 {
		t.Errorf("of %d changed documents the check took %d: too few to say it takes what it should", rounds, taken)
	}
}

func FuzzHoldDecidesAsTheReference(f *testing.F) {
	messages, documents := corpus(rand.New(rand.NewSource(3)))
	for i, raw := range documents {
		f.Add(uint8(slices.IndexFunc(Schema, func(m Message) bool { return m.Name == messages[i].Name })), raw)
	}
	f.Fuzz(func(t *testing.T, which uint8, raw []byte) {
		decidesAsTheReference(t, &Schema[int(which)%len(Schema)], raw)
	})
}

// What the check refuses on purpose where the check it replaced did not:
// each is something in the bytes that the decoded value did not show.
func TestHoldRefusesWhatADecodedValueHides(t *testing.T) {
	over := `{"evidence":{"platform":"tdx","evidence":{"quote":"` + strings.Repeat(u+`0041`, smallestEvidence/6) + `"}},"phase":"running","launch":"bGF1bmNo","signature":"c2ln","events":[]}`
	for name, tc := range map[string]struct{ message, document string }{
		"a member named twice":                   {MessageRefusal, `{"error":"text","error":"busy"}`},
		"a platform named twice":                 {MessageAttestation, `{"evidence":{"platform":"other","platform":"tdx","evidence":{}},"phase":"running","launch":"bGF1bmNo","signature":"c2ln","events":[]}`},
		"a member's name written with an escape": {MessageRefusal, `{"` + u + `0065rror":"busy"}`},
		"a code written with an escape":          {MessageRefusal, `{"error":"bus` + u + `0079"}`},
		"a digest written with an escape":        {MessageState, `{"phase":"ready","instance_key":"a2V5","launch":"bGF1bmNo","signature":"c2ln","events":["sha256:` + u + `0031` + testDigest[8:] + `"]}`},
		"text that is not UTF-8":                 {MessagePlatform, "{\"fmspc\":\"\xff\",\"ca\":\"platform\"}"},
		"evidence over its bound as written":     {MessageAttestation, over},
	} {
		msg, err := message(tc.message)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := referenceEncode(tc.message, json.RawMessage(tc.document)); err != nil {
			t.Errorf("%s: the reference refuses it too (%v), so it shows no difference", name, err)
		}
		if err := hold(msg, []byte(tc.document)); err == nil {
			t.Errorf("%s: taken", name)
		}
		if _, err := Encode(tc.message, json.RawMessage(tc.document)); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
}

// What a string holds is measured as the JSON library reads it, and read as
// base64 as the base64 library reads it.
func TestMeasuredReadsTextAsTheLibraries(t *testing.T) {
	rng := rand.New(rand.NewSource(4))
	parts := []string{
		"A", "b", "0", "+", "/", "QUJD", "=", "==", `\n`, `\r`, `\r\n`, " ", "-", "_", `\"`, `\\`, `\/`, `\b`, `\f`, `\t`, u + `0041`, u + `003d`, u + `000A`, u + `00e9`, u + `20ac`,
		u + `d83d` + u + `de00`, u + `d83d`, u + `de00`, u + `d83d` + u + `0041`, u + `D83D` + u + `DE00`, "é", "€", "\U0001f600", "\x7f",
	}
	for n := 0; n < 200000; n++ {
		var written strings.Builder
		written.WriteByte('"')
		for i := rng.Intn(14); i > 0; i-- {
			written.WriteString(parts[rng.Intn(len(parts))])
		}
		written.WriteByte('"')
		var text string
		if err := json.Unmarshal([]byte(written.String()), &text); err != nil {
			t.Fatalf("the test wrote a string the library does not read: %s: %v", written.String(), err)
		}
		r := reader{b: []byte(written.String())}
		m, err := r.measured()
		if err != nil || r.i != len(r.b) {
			t.Fatalf("%s: %v, read to %d of %d", written.String(), err, r.i, len(r.b))
		}
		if m.size != int64(len(text)) {
			t.Fatalf("%s: measured %d bytes, and the library reads %d", written.String(), m.size, len(text))
		}
		decoded, err := base64.StdEncoding.DecodeString(text)
		if got, ok := m.base64(); ok != (err == nil) || (ok && got != int64(len(decoded))) {
			t.Fatalf("%s: read as base64 of %d bytes (%v), and the library says %d (%v)", written.String(), got, ok, len(decoded), err)
		}
		r = reader{b: []byte(written.String())}
		between, plain, err := r.text()
		if err != nil || r.i != len(r.b) || plain != !strings.Contains(written.String(), `\`) || (plain && string(between) != text) {
			t.Fatalf("%s: read as %q, plain %v: %v", written.String(), between, plain, err)
		}
	}
}

// answer is a guest's fullest answer to a bind, at the size one has.
func answer() []byte {
	rng := rand.New(rand.NewSource(5))
	quote := make([]byte, 8000)
	rng.Read(quote)
	launch := make([]byte, 3000)
	rng.Read(launch)
	steps := make([]any, len(Steps))
	for i, step := range Steps {
		steps[i] = map[string]any{"name": string(step), "us": 1500 + i}
	}
	attestation := map[string]any{
		"evidence": map[string]any{"platform": "tdx", "evidence": map[string]any{"quote": base64.StdEncoding.EncodeToString(quote)}},
		"phase":    "running", "launch": base64.StdEncoding.EncodeToString(launch), "signature": base64.StdEncoding.EncodeToString(quote[:64]),
		"events": []any{testDigest, testDigest, testDigest}, "bind": base64.StdEncoding.EncodeToString(launch[:1200]), "bind_signature": base64.StdEncoding.EncodeToString(quote[:64]),
	}
	raw, err := json.Marshal(map[string]any{
		"phase": "running", "sealed": "taken", "all_processors": false, "admission": steps, "attestation": attestation,
		"receipt": map[string]any{"receipt": base64.StdEncoding.EncodeToString(launch[:600]), "signature": base64.StdEncoding.EncodeToString(quote[:64])},
	})
	if err != nil {
		panic(err)
	}
	return raw
}

// A message the encoder wrote is held to the schema without an allocation.
func TestHoldAllocatesNothing(t *testing.T) {
	msg, err := message(MessageBound)
	if err != nil {
		t.Fatal(err)
	}
	raw := answer()
	if err := hold(msg, raw); err != nil {
		t.Fatal(err)
	}
	if allocations := testing.AllocsPerRun(200, func() {
		if hold(msg, raw) != nil {
			panic("refused")
		}
	}); allocations != 0 {
		t.Errorf("holding a bind's answer of %d bytes took %v allocations", len(raw), allocations)
	}
}

func BenchmarkHold(b *testing.B) {
	msg, _ := message(MessageBound)
	raw := answer()
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for b.Loop() {
		if err := hold(msg, raw); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkReference is what the check cost before it read the bytes: the
// rendered answer decoded into a tree, and the tree walked.
func BenchmarkReference(b *testing.B) {
	msg, _ := message(MessageBound)
	raw := answer()
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for b.Loop() {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var tree any
		if err := dec.Decode(&tree); err != nil {
			b.Fatal(err)
		}
		if err := referenceCheckMessage(msg, tree); err != nil {
			b.Fatal(err)
		}
	}
}
