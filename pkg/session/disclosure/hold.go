package disclosure

import (
	"errors"
	"fmt"
	"math"
	"unicode/utf8"
)

// A message is held to the schema as the bytes that leave the guest, with
// nothing decoded in between that could differ from what is sent. A name, a
// code or a digest written with an escape is not the schema's. A member named
// twice is refused, and so is text that is not UTF-8. Evidence is bounded as
// it is written.

// maxNesting is how deep a document nests at most: the JSON library's own
// bound, which every message has passed before it is held.
const maxNesting = 10000

var (
	errNotJSON   = errors.New("not a JSON document")
	errNotUTF8   = errors.New("text that is not UTF-8")
	errTooDeep   = errors.New("a document nested too deep")
	errNotObject = errors.New("not an object")
	errUnlisted  = errors.New("a member is not in the schema")
	errTwice     = errors.New("a member is named twice")
	errCode      = errors.New("not a code of the list")
	errFlag      = errors.New("not a flag")
	errCounter   = errors.New("not a counter")
	errCount     = errors.New("a counter beyond its bound")
	errDigest    = errors.New("not a digest")
	errDocument  = errors.New("not a document")
	errDocSize   = errors.New("a document beyond its bound")
	errSealed    = errors.New("not sealed bytes")
	errSealSize  = errors.New("sealed bytes beyond their bound")
	errEvidence  = errors.New("not evidence")
	errEvidSize  = errors.New("evidence beyond its bound")
	errList      = errors.New("a list beyond its bound")
	errMembers   = errors.New("a message of more members than the encoder counts")
)

// hold reports whether raw is one document that says what msg may say and
// nothing else.
func hold(msg *Message, raw []byte) error {
	r := reader{b: raw}
	if err := r.message(msg); err != nil {
		return err
	}
	if r.space(); r.i != len(r.b) {
		return errNotJSON
	}
	return nil
}

// reader reads a document from its first byte on.
type reader struct {
	b     []byte
	i     int
	depth int
}

func (r *reader) space() {
	for r.i < len(r.b) {
		switch r.b[r.i] {
		case ' ', '\t', '\r', '\n':
			r.i++
		default:
			return
		}
	}
}

// at reports whether the next byte is c.
func (r *reader) at(c byte) bool { return r.i < len(r.b) && r.b[r.i] == c }

// word takes the literal if it is next.
func (r *reader) word(literal string) bool {
	if len(r.b)-r.i < len(literal) || string(r.b[r.i:r.i+len(literal)]) != literal {
		return false
	}
	r.i += len(literal)
	return true
}

func (r *reader) down() error {
	if r.depth++; r.depth > maxNesting {
		return errTooDeep
	}
	return nil
}

// members reads an object's members: each calls one with its name and
// whether the name is written plainly, standing before its value.
func (r *reader) members(one func(name []byte, plain bool) error) error {
	if !r.at('{') {
		return errNotObject
	}
	if err := r.down(); err != nil {
		return err
	}
	r.i++
	if r.space(); r.at('}') {
		r.i++
		r.depth--
		return nil
	}
	for {
		r.space()
		name, plain, err := r.text()
		if err != nil {
			return err
		}
		if r.space(); !r.at(':') {
			return errNotJSON
		}
		r.i++
		r.space()
		if err := one(name, plain); err != nil {
			return err
		}
		r.space()
		switch {
		case r.at(','):
			r.i++
		case r.at('}'):
			r.i++
			r.depth--
			return nil
		default:
			return errNotJSON
		}
	}
}

// message holds the object that is next to msg.
func (r *reader) message(msg *Message) error {
	if len(msg.Fields) > 64 {
		return errMembers
	}
	r.space()
	// named are the members the object names, said the ones it gives a value.
	var named, said uint64
	err := r.members(func(name []byte, plain bool) error {
		index := -1
		for i := range msg.Fields {
			if plain && string(name) == msg.Fields[i].Name {
				index = i
				break
			}
		}
		if index < 0 {
			return errUnlisted
		}
		bit := uint64(1) << index
		if named&bit != 0 {
			return errTwice
		}
		named |= bit
		// A member that is null says nothing, as one left out.
		if r.word("null") {
			return nil
		}
		field := &msg.Fields[index]
		if err := r.field(field); err != nil {
			return fmt.Errorf("member %q: %w", field.Name, err)
		}
		said |= bit
		return nil
	})
	if err != nil {
		return err
	}
	for i := range msg.Fields {
		if said&(1<<i) == 0 && !msg.Fields[i].Optional {
			return fmt.Errorf("member %q is missing", msg.Fields[i].Name)
		}
	}
	return nil
}

// field holds the value that is next to field.
func (r *reader) field(field *Field) error {
	switch field.Kind {
	case KindCode:
		text, plain, err := r.text()
		if err != nil || !plain || !listed(field.Codes, text) {
			return errCode
		}
	case KindFlag:
		if !r.word("true") && !r.word("false") {
			return errFlag
		}
	case KindCounter:
		n, whole, ok := r.counter()
		if !ok {
			return errCounter
		}
		if !whole || n < 0 || n > field.Max {
			return errCount
		}
	case KindDigest:
		text, plain, err := r.text()
		if err != nil || !plain || !isDigest(text) {
			return errDigest
		}
	case KindPublic:
		// A document travels as base64 of its bytes, a signature or a key in
		// PEM as its own text: either way the bound is on what it decodes to
		// at most.
		measure, err := r.measured()
		if err != nil {
			return errDocument
		}
		size := measure.size
		if decoded, ok := measure.base64(); ok {
			size = decoded
		}
		if size > field.Max {
			return errDocSize
		}
	case KindSealed:
		// Ciphertext travels as base64 of its bytes, and is nothing else.
		measure, err := r.measured()
		if err != nil {
			return errSealed
		}
		if decoded, ok := measure.base64(); !ok || decoded > field.Max {
			return errSealSize
		}
	case KindEvidence:
		return r.evidence(field)
	case KindList:
		return r.list(field)
	case KindMessage:
		msg, err := message(field.Message)
		if err != nil {
			return err
		}
		return r.message(msg)
	default:
		return fmt.Errorf("kind %q is not one the encoder knows", field.Kind)
	}
	return nil
}

// evidence holds the envelope the verifiers take: a platform tag and that
// platform's own statement, which is theirs to read.
func (r *reader) evidence(field *Field) error {
	if !r.at('{') {
		return errEvidence
	}
	start := r.i
	var tagged, stated bool
	err := r.members(func(name []byte, plain bool) error {
		switch {
		case plain && string(name) == "platform" && !tagged:
			tag, plainly, err := r.text()
			if err != nil || !plainly || !listed(field.Codes, tag) {
				return errEvidence
			}
			tagged = true
		case plain && string(name) == "evidence" && !stated:
			if !r.at('{') {
				return errEvidence
			}
			if err := r.value(); err != nil {
				return err
			}
			stated = true
		default:
			return errEvidence
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !tagged || !stated {
		return errEvidence
	}
	if int64(r.i-start) > field.Max {
		return errEvidSize
	}
	return nil
}

func (r *reader) list(field *Field) error {
	if !r.at('[') {
		return errList
	}
	if err := r.down(); err != nil {
		return err
	}
	r.i++
	if r.space(); r.at(']') {
		r.i++
		r.depth--
		return nil
	}
	for items := int64(1); ; items++ {
		if items > field.Max {
			return errList
		}
		r.space()
		if err := r.field(field.Item); err != nil {
			return err
		}
		r.space()
		switch {
		case r.at(','):
			r.i++
		case r.at(']'):
			r.i++
			r.depth--
			return nil
		default:
			return errNotJSON
		}
	}
}

// counter reads the number that is next. It is whole if it is written as a
// whole number that fits: with no fraction and no exponent.
func (r *reader) counter() (n int64, whole, ok bool) {
	start := r.i
	if err := r.number(); err != nil {
		return 0, false, false
	}
	written := r.b[start:r.i]
	negative := written[0] == '-'
	if negative {
		written = written[1:]
	}
	for _, c := range written {
		digit := int64(c - '0')
		if c < '0' || c > '9' || n > (math.MaxInt64-digit)/10 {
			return 0, false, true
		}
		n = n*10 + digit
	}
	if negative {
		n = -n
	}
	return n, true, true
}

// number reads the number that is next, by JSON's grammar.
func (r *reader) number() error {
	i := r.i
	digits := func() bool {
		from := i
		for i < len(r.b) && r.b[i] >= '0' && r.b[i] <= '9' {
			i++
		}
		return i > from
	}
	if i < len(r.b) && r.b[i] == '-' {
		i++
	}
	switch {
	case i < len(r.b) && r.b[i] == '0':
		i++
	case !digits():
		return errNotJSON
	}
	if i < len(r.b) && r.b[i] == '.' {
		if i++; !digits() {
			return errNotJSON
		}
	}
	if i < len(r.b) && (r.b[i] == 'e' || r.b[i] == 'E') {
		if i++; i < len(r.b) && (r.b[i] == '+' || r.b[i] == '-') {
			i++
		}
		if !digits() {
			return errNotJSON
		}
	}
	r.i = i
	return nil
}

// value reads one value of any kind and holds it to JSON's grammar, to
// UTF-8 and to the bound on nesting: what a platform states is its own.
func (r *reader) value() error {
	if r.space(); r.i >= len(r.b) {
		return errNotJSON
	}
	switch c := r.b[r.i]; {
	case c == '"':
		_, _, err := r.text()
		return err
	case c == '{':
		return r.members(func([]byte, bool) error { return r.value() })
	case c == '[':
		if err := r.down(); err != nil {
			return err
		}
		r.i++
		if r.space(); r.at(']') {
			r.i++
			r.depth--
			return nil
		}
		for {
			if err := r.value(); err != nil {
				return err
			}
			r.space()
			switch {
			case r.at(','):
				r.i++
			case r.at(']'):
				r.i++
				r.depth--
				return nil
			default:
				return errNotJSON
			}
		}
	case c == '-' || (c >= '0' && c <= '9'):
		return r.number()
	case r.word("true"), r.word("false"), r.word("null"):
		return nil
	}
	return errNotJSON
}

// Classes of a byte inside a string.
const (
	// inAlphabet is a character of base64's alphabet.
	inAlphabet = 1 << iota
	// isPlain is a byte that stands for itself: no quote, no backslash, no
	// control character and no part of a longer UTF-8 sequence.
	isPlain
)

var class = func() (t [256]byte) {
	for c := 0x20; c < utf8.RuneSelf; c++ {
		if c != '"' && c != '\\' {
			t[c] = isPlain
		}
	}
	for _, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" {
		t[c] |= inAlphabet
	}
	return t
}()

// text reads the string that is next and returns what stands between its
// quotes, and whether that is written plainly: with no escape in it.
func (r *reader) text() (between []byte, plain bool, err error) {
	if !r.at('"') {
		return nil, false, errNotJSON
	}
	start := r.i + 1
	plain = true
	for i := start; i < len(r.b); {
		c := r.b[i]
		switch {
		case class[c]&isPlain != 0:
			i++
		case c == '"':
			r.i = i + 1
			return r.b[start:i], plain, nil
		case c == '\\':
			_, n := escaped(r.b[i:])
			if n == 0 {
				return nil, false, errNotJSON
			}
			i, plain = i+n, false
		case c < 0x20:
			return nil, false, errNotJSON
		default:
			char, n := utf8.DecodeRune(r.b[i:])
			if char == utf8.RuneError && n == 1 {
				return nil, false, errNotUTF8
			}
			i += n
		}
	}
	return nil, false, errNotJSON
}

// measure is what a string holds, counted as it is read: the bytes of its
// text, and how that text reads as base64.
type measure struct {
	size int64
	// alphabet counts the characters of base64's alphabet, pads the padding
	// after them. other is set by anything base64 does not hold.
	alphabet int64
	pads     int
	other    bool
}

// add counts one byte of the text.
func (m *measure) add(c byte) {
	m.size++
	switch {
	case c == '\r' || c == '\n':
		// Base64 as the library reads it skips line ends.
	case c == '=':
		if m.pads++; m.pads > 2 {
			m.other = true
		}
	case class[c]&inAlphabet != 0 && m.pads == 0:
		m.alphabet++
	default:
		m.other = true
	}
}

// base64 reports whether the text is base64 as the library's standard
// encoding reads it, and how many bytes it decodes to.
func (m *measure) base64() (int64, bool) {
	if m.other {
		return 0, false
	}
	whole, rest := m.alphabet/4*3, m.alphabet%4
	switch {
	case m.pads == 0 && rest == 0:
		return whole, true
	case m.pads == 1 && rest == 3:
		return whole + 2, true
	case m.pads == 2 && rest == 2:
		return whole + 1, true
	}
	return 0, false
}

// measured reads the string that is next and measures what it holds.
func (r *reader) measured() (measure, error) {
	var m measure
	if !r.at('"') {
		return m, errNotJSON
	}
	i := r.i + 1
	for i < len(r.b) {
		// Most of a document is a run of the alphabet.
		run := i
		for i < len(r.b) && class[r.b[i]]&inAlphabet != 0 {
			i++
		}
		if run = i - run; run > 0 {
			m.size += int64(run)
			if m.pads == 0 {
				m.alphabet += int64(run)
			} else {
				m.other = true
			}
		}
		if i >= len(r.b) {
			break
		}
		c := r.b[i]
		switch {
		case class[c]&isPlain != 0:
			m.add(c)
			i++
		case c == '"':
			r.i = i + 1
			return m, nil
		case c == '\\':
			char, n := escaped(r.b[i:])
			if n == 0 {
				return m, errNotJSON
			}
			if i += n; char < utf8.RuneSelf {
				m.add(byte(char))
			} else {
				m.size += int64(utf8.RuneLen(char))
				m.other = true
			}
		case c < 0x20:
			return m, errNotJSON
		default:
			char, n := utf8.DecodeRune(r.b[i:])
			if char == utf8.RuneError && n == 1 {
				return m, errNotUTF8
			}
			m.size += int64(n)
			m.other = true
			i += n
		}
	}
	return m, errNotJSON
}

// escaped reads the escape that opens b and returns the character it stands
// for and the bytes it takes, none if it is no escape. Half of a surrogate
// pair on its own stands for the replacement character, as the JSON library
// reads it.
func escaped(b []byte) (rune, int) {
	if len(b) < 2 {
		return 0, 0
	}
	switch b[1] {
	case '"', '\\', '/':
		return rune(b[1]), 2
	case 'b':
		return '\b', 2
	case 'f':
		return '\f', 2
	case 'n':
		return '\n', 2
	case 'r':
		return '\r', 2
	case 't':
		return '\t', 2
	case 'u':
		char, ok := hex4(b[2:])
		if !ok {
			return 0, 0
		}
		const high, low, end = 0xd800, 0xdc00, 0xe000
		if char < high || char >= end {
			return char, 6
		}
		if char < low && len(b) >= 8 && b[6] == '\\' && b[7] == 'u' {
			if second, ok := hex4(b[8:]); ok && second >= low && second < end {
				return (char-high)<<10 | (second - low) + 0x10000, 12
			}
		}
		return utf8.RuneError, 6
	}
	return 0, 0
}

func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var char rune
	for _, c := range b[:4] {
		switch {
		case c >= '0' && c <= '9':
			c -= '0'
		case c >= 'a' && c <= 'f':
			c -= 'a' - 10
		case c >= 'A' && c <= 'F':
			c -= 'A' - 10
		default:
			return 0, false
		}
		char = char<<4 | rune(c)
	}
	return char, true
}

func listed(codes []Code, text []byte) bool {
	for _, code := range codes {
		if string(text) == string(code) {
			return true
		}
	}
	return false
}

// isDigest reports whether text is sha256:<64 lowercase hex>.
func isDigest(text []byte) bool {
	const prefix = "sha256:"
	if len(text) != len(prefix)+64 || string(text[:len(prefix)]) != prefix {
		return false
	}
	for _, c := range text[len(prefix):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
