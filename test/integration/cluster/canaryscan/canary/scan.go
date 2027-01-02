package canary

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxDepth    = 8
	maxExpanded = 16 << 20
	// minBase64Run is the base64 of a 4-byte address, the shortest value Scan decodes.
	minBase64Run    = 6
	base64Alphabets = `A-Za-z0-9+/_-`
	maxLeadingWords = 4
	maxNesting      = 64
)

// ErrBound reports a response that nests or expands beyond what Scan decodes.
var ErrBound = errors.New("response exceeds the scan bound")

var errNotDER = errors.New("not DER")

var (
	pemBegin        = []byte("-----BEGIN ")
	utf8BOM         = []byte{0xef, 0xbb, 0xbf}
	percentEscape   = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	backslashEscape = regexp.MustCompile(`\\(?:[bfnrt"\\/]|u[0-9A-Fa-f]{4})`)
	controlEscapes  = map[byte]byte{'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}
	base64Runs      = regexp.MustCompile(fmt.Sprintf(`[%[1]s]{%[2]d,}(?:\r?\n[%[1]s]+)*|[%[1]s]+(?:\r?\n[%[1]s]+)+`, base64Alphabets, minBase64Run))
	leadingWord     = regexp.MustCompile(`^[a-z0-9]+[-_]`)
	jsonNesting     = map[json.Token]int{
		json.Delim('['): 1,
		json.Delim('{'): 1,
		json.Delim(']'): -1,
		json.Delim('}'): -1,
	}
)

// decoders each return the layers data holds in their encoding, or none. Every
// layer goes through all of them; their order sets only the path reported first
// and the hits found before an error. A layer from a cutShort decoder, and
// every layer under it, may end early.
var decoders = []struct {
	name     string
	layers   func([]byte) ([][]byte, error)
	cutShort bool
}{
	{name: "gzip", layers: gzipLayers},
	{name: "json", layers: jsonLayers},
	{name: "escape", layers: escapeLayers},
	{name: "percent", layers: percentLayers},
	{name: "pem", layers: pemLayers},
	{
		name:     "base64",
		layers:   base64LayersWithoutLastLine,
		cutShort: true,
	},
	{name: "base64", layers: base64Layers},
	{name: "der", layers: derLayers},
}

// Hit is a canary found in a response. Path names the decodings, outermost
// first, that reveal it.
type Hit struct {
	Field string
	Path  string
}

type scanner struct {
	canaries []Canary
	expanded int
	scanned  map[scannedLayer]bool
	found    map[string]string
}

type scannedLayer struct {
	digest   [sha256.Size]byte
	cutShort bool
}

// Scan returns a hit for each canary found in response or in the layers it
// decodes, up to 8 decodings and 16 MiB of decoded layers in total. A word
// that happens to decode as base64 counts as a decoding too. It returns
// ErrBound beyond either bound, and an error for an empty canary set or a
// damaged layer. With an error it also returns the hits found before it
// stopped.
func Scan(response []byte, canaries []Canary) ([]Hit, error) {
	if err := checkCanaries(canaries); err != nil {
		return nil, err
	}
	s := &scanner{
		canaries: canaries,
		scanned:  map[scannedLayer]bool{},
		found:    map[string]string{},
	}
	err := s.scanLayer(response, "response", 0, false)
	return s.hits(), err
}

func checkCanaries(canaries []Canary) error {
	if len(canaries) == 0 {
		return errors.New("no canary to scan for")
	}
	for _, c := range canaries {
		if len(c.forms) == 0 {
			return fmt.Errorf("canary for %s was not made by New", c.Field)
		}
	}
	return nil
}

// scanLayer skips a layer it already scanned, so the layer counts once
// against the size bound. In a layer that may be cut short, a gzip stream
// that ends early is not an error.
// INVARIANT: decoders read only data, so a repeated layer decodes the same.
func (s *scanner) scanLayer(data []byte, path string, depth int, cutShort bool) error {
	if !s.firstScan(data, cutShort) {
		return nil
	}
	if err := s.checkBounds(data, path, depth); err != nil {
		return err
	}
	s.match(data, path)
	for _, decoder := range decoders {
		layers, err := decoder.layers(data)
		if err != nil && !endsEarlyInACutShortLayer(err, cutShort) {
			return fmt.Errorf("%s/%s: %w", path, decoder.name, err)
		}
		if err := s.scanLayers(layers, path+"/"+decoder.name, depth+1, cutShort || decoder.cutShort); err != nil {
			return err
		}
	}
	return nil
}

func endsEarlyInACutShortLayer(err error, cutShort bool) bool {
	return cutShort && errors.Is(err, io.ErrUnexpectedEOF)
}

func (s *scanner) scanLayers(layers [][]byte, path string, depth int, cutShort bool) error {
	for _, layer := range layers {
		if err := s.scanLayer(layer, path, depth, cutShort); err != nil {
			return err
		}
	}
	return nil
}

// firstScan reports a layer seen only cut short as new when it turns up whole.
func (s *scanner) firstScan(data []byte, cutShort bool) bool {
	layer := scannedLayer{
		digest:   sha256.Sum256(data),
		cutShort: cutShort,
	}
	if s.scanned[layer] {
		return false
	}
	s.scanned[layer] = true
	return true
}

func (s *scanner) checkBounds(data []byte, path string, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%w: %s nests deeper than %d decodings", ErrBound, path, maxDepth)
	}
	s.expanded += len(data)
	if s.expanded > maxExpanded {
		return fmt.Errorf("%w: %s expands beyond %d bytes", ErrBound, path, maxExpanded)
	}
	return nil
}

func (s *scanner) match(data []byte, path string) {
	for _, c := range s.canaries {
		if _, seen := s.found[c.Field]; !seen && c.occursIn(data) {
			s.found[c.Field] = path
		}
	}
}

func (s *scanner) hits() []Hit {
	hits := make([]Hit, 0, len(s.found))
	for field, path := range s.found {
		hits = append(hits, Hit{
			Field: field,
			Path:  path,
		})
	}
	slices.SortFunc(hits, func(a, b Hit) int { return strings.Compare(a.Field, b.Field) })
	return hits
}

// gzipLayers reads one byte past maxExpanded at most, so an oversized stream
// trips the size bound.
func gzipLayers(data []byte) ([][]byte, error) {
	if !bytes.HasPrefix(data, []byte{0x1f, 0x8b, 0x08}) {
		return nil, nil
	}
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	layer, err := io.ReadAll(io.LimitReader(reader, maxExpanded+1))
	if err != nil {
		return nil, err
	}
	return [][]byte{layer}, nil
}

// jsonLayers returns every key and string value of data, in document order,
// up to the first byte that is not JSON. JSON nested deeper than 64 arrays or
// objects is ErrBound.
func jsonLayers(data []byte) ([][]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, utf8BOM)))
	decoder.UseNumber()
	var strs [][]byte
	for depth := 0; ; {
		token, err := decoder.Token()
		if err != nil {
			return strs, nil
		}
		if depth += jsonNesting[token]; depth > maxNesting {
			return nil, fmt.Errorf("%w: JSON nests deeper than %d arrays or objects", ErrBound, maxNesting)
		}
		if str, ok := token.(string); ok {
			strs = append(strs, []byte(str))
		}
	}
}

// escapeLayers rewrites each JSON backslash escape in text that is not one
// JSON value, which the JSON layer reads, and keeps any other backslash. It
// reaches JSON behind a prefix, such as HTTP headers, and text quoted by Go's %q.
func escapeLayers(data []byte) ([][]byte, error) {
	if !isText(data) || !backslashEscape.Match(data) || json.Valid(bytes.TrimPrefix(data, utf8BOM)) {
		return nil, nil
	}
	return [][]byte{backslashEscape.ReplaceAllFunc(data, unescapeBackslash)}, nil
}

func unescapeBackslash(escape []byte) []byte {
	if escape[1] == 'u' {
		code, _ := strconv.ParseUint(string(escape[2:]), 16, 16)
		return utf8.AppendRune(nil, rune(code))
	}
	if control, ok := controlEscapes[escape[1]]; ok {
		return []byte{control}
	}
	return escape[1:]
}

// percentLayers rewrites each %XX escape in text to its byte and keeps any
// other %.
func percentLayers(data []byte) ([][]byte, error) {
	if !isText(data) || !percentEscape.Match(data) {
		return nil, nil
	}
	return [][]byte{percentEscape.ReplaceAllFunc(data, unescapeByte)}, nil
}

func unescapeByte(escape []byte) []byte {
	unescaped, _ := hex.DecodeString(string(escape[1:]))
	return unescaped
}

// isText reports whether data holds no control byte but \b \t \n \v \f \r and
// escape, which text in UTF-8 or Latin-1 holds, as after a decoded \f or in a
// terminal color code.
func isText(data []byte) bool {
	return !slices.ContainsFunc(data, isBinaryControl)
}

func isBinaryControl(b byte) bool {
	return b < ' ' && (b < '\b' || b > '\r') && b != '\x1b'
}

// pemLayers decodes the block at each "-----BEGIN ", which may follow a label
// on its line or be indented. Each block is read only up to the next one.
func pemLayers(data []byte) ([][]byte, error) {
	var blocks [][]byte
	parts := bytes.Split(data, pemBegin)
	for i := 1; i < len(parts); i++ {
		if block, _ := pem.Decode(unindented(parts[i-1], parts[i])); block != nil {
			blocks = append(blocks, block.Bytes)
		}
	}
	return blocks, nil
}

// unindented returns the block that follows before, with the indent of its
// BEGIN line removed from its other lines.
func unindented(before, part []byte) []byte {
	block := append(slices.Clone(pemBegin), part...)
	indent := before[bytes.LastIndexByte(before, '\n')+1:]
	if len(indent) == 0 || len(bytes.Trim(indent, " \t")) > 0 {
		return block
	}
	return bytes.ReplaceAll(block, append([]byte("\n"), indent...), []byte("\n"))
}

// base64Layers decodes each value of base64 or base64url in data, padded or
// not, and line-wrapped or not. A value next to an escape is a fragment of a
// longer value and is skipped; the JSON, escape or percent layer
// decodes the whole value.
func base64Layers(data []byte) ([][]byte, error) {
	return decodeValues(data, decodeValue), nil
}

// base64LayersWithoutLastLine decodes each line-wrapped value of data without
// its last line, which may be a word on the line after the value.
func base64LayersWithoutLastLine(data []byte) ([][]byte, error) {
	return decodeValues(data, decodeWithoutLastLine), nil
}

func decodeValues(data []byte, decode func([]byte, span) [][]byte) [][]byte {
	var layers [][]byte
	for _, run := range base64Runs.FindAllIndex(data, -1) {
		for _, value := range runValues(data, run[0], run[1]) {
			layers = append(layers, decode(data, value)...)
		}
	}
	return layers
}

type span struct {
	start, end int
}

func isEscaped(data []byte, value span) bool {
	before := value.start > 0 && strings.IndexByte(`%\`, data[value.start-1]) >= 0
	after := value.end < len(data) && strings.IndexByte(`%\`, data[value.end]) >= 0
	return before || after
}

// runValues splits the run data[start:end] into wrapped values. A word line or
// a label such as "sha256-" before a value makes a line longer than the value
// and splits it, so the pieces are also joined again, ahead of the pieces.
func runValues(data []byte, start, end int) []span {
	values := wrappedValues(data, start, end)
	var rejoined []span
	for i, value := range values {
		rejoined = append(rejoined, rejoinedValues(data, value, values[i+1:])...)
	}
	return append(rejoined, values...)
}

// rejoinedValues returns the value that starts on the last line of value and,
// for a value of two lines, the one that starts as far before the end of its
// first line as its last line is wide.
func rejoinedValues(data []byte, value span, after []span) []span {
	lastBreak := bytes.LastIndexByte(data[value.start:value.end], '\n')
	if lastBreak < 0 {
		return nil
	}
	last := span{
		start: value.start + lastBreak + 1,
		end:   value.end,
	}
	end := continuedEnd(data, last, after)
	rejoined := []span{
		{
			start: last.start,
			end:   end,
		},
	}
	if firstEnd, ok := firstOfTwoLinesEnd(data, value); ok {
		rejoined = append(rejoined, span{
			start: firstEnd - (last.end - last.start),
			end:   end,
		})
	}
	return rejoined
}

// continuedEnd is the end of the value that starts at line: the end of the
// next value when that starts no wider than line.
func continuedEnd(data []byte, line span, after []span) int {
	if len(after) == 0 || firstLineWidth(data, after[0]) > line.end-line.start {
		return line.end
	}
	return after[0].end
}

func firstOfTwoLinesEnd(data []byte, value span) (int, bool) {
	if bytes.Count(data[value.start:value.end], []byte("\n")) != 1 {
		return 0, false
	}
	return value.start + firstLineWidth(data, value), true
}

func firstLineWidth(data []byte, value span) int {
	line, _, _ := bytes.Cut(data[value.start:value.end], []byte("\n"))
	return lineLength(line)
}

func lineLength(line []byte) int {
	return len(bytes.TrimSuffix(line, []byte("\r")))
}

// wrappedValues splits the run data[start:end] into values. A value is a
// line, any lines of the same width after it, and at most one shorter line
// that ends it. A longer line, or any line after a shorter one, starts the
// next value.
func wrappedValues(data []byte, start, end int) []span {
	var values []span
	width, open := 0, false
	for _, line := range bytes.Split(data[start:end], []byte("\n")) {
		lineEnd := start + lineLength(line)
		if length := lineEnd - start; !open || length > width {
			values = append(values, span{start: start, end: lineEnd})
			width, open = length, true
		} else {
			values[len(values)-1].end = lineEnd
			open = length == width
		}
		start += len(line) + 1
	}
	return values
}

func withoutLineBreaks(value []byte) []byte {
	return bytes.ReplaceAll(bytes.ReplaceAll(value, []byte("\r"), nil), []byte("\n"), nil)
}

func decodeValue(data []byte, value span) [][]byte {
	if isEscaped(data, value) {
		return nil
	}
	return decodeBase64(withoutLineBreaks(data[value.start:value.end]))
}

func decodeWithoutLastLine(data []byte, value span) [][]byte {
	lastBreak := bytes.LastIndexByte(data[value.start:value.end], '\n')
	if lastBreak < 0 {
		return nil
	}
	return decodeValue(data, span{
		start: value.start,
		end:   value.start + lastBreak,
	})
}

// alphabet is base64url for a value that uses a character only base64url has.
func alphabet(value []byte) *base64.Encoding {
	if bytes.ContainsAny(value, "-_") {
		return base64.RawURLEncoding
	}
	return base64.RawStdEncoding
}

// decodeBase64 decodes value in its alphabet. A value with - or _ may also be
// base64 behind words that end in one, as in "sha256-" or "nonce_sha256-":
// the part after the last - or _ is also decoded as base64, and the part after
// each of the first 4 leading words of lowercase letters and digits is decoded
// in its alphabet.
func decodeBase64(value []byte) [][]byte {
	layers := decodeWith(alphabet(value), value)
	if last := bytes.LastIndexAny(value, "-_"); last >= 0 {
		layers = append(layers, decodeWith(base64.RawStdEncoding, value[last+1:])...)
	}
	for range maxLeadingWords {
		word := leadingWord.Find(value)
		if word == nil {
			break
		}
		value = value[len(word):]
		layers = append(layers, decodeWith(alphabet(value), value)...)
	}
	return layers
}

func decodeWith(encoding *base64.Encoding, value []byte) [][]byte {
	if len(value) < minBase64Run {
		return nil
	}
	layer, err := encoding.DecodeString(string(value))
	if err != nil {
		return nil
	}
	return [][]byte{layer}
}

// derLayers returns the contents of every primitive value when data is one or
// more DER elements.
func derLayers(data []byte) ([][]byte, error) {
	contents, err := appendDERElements(nil, data, 0)
	if errors.Is(err, errNotDER) {
		return nil, nil
	}
	return contents, err
}

func appendDERElements(contents [][]byte, data []byte, nesting int) ([][]byte, error) {
	if nesting > maxNesting {
		return nil, fmt.Errorf("%w: DER nests deeper than %d elements", ErrBound, maxNesting)
	}
	for len(data) > 0 {
		var value asn1.RawValue
		var err error
		if data, err = asn1.Unmarshal(data, &value); err != nil {
			return nil, errNotDER
		}
		if !value.IsCompound {
			contents = append(contents, primitiveContents(value))
			continue
		}
		if contents, err = appendDERElements(contents, value.Bytes, nesting+1); err != nil {
			return nil, err
		}
	}
	return contents, nil
}

// primitiveContents drops the unused-bits octet of a BIT STRING, so an
// encoding inside one decodes.
func primitiveContents(value asn1.RawValue) []byte {
	if value.Class == asn1.ClassUniversal && value.Tag == asn1.TagBitString && len(value.Bytes) > 0 {
		return value.Bytes[1:]
	}
	return value.Bytes
}
