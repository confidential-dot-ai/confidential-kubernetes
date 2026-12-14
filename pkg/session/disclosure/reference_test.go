package disclosure

// The check the encoder made before it held a message's bytes: it decoded
// what it had rendered into a tree and walked the tree. It is kept here as
// the reference the tests hold the encoder to, unchanged but for its names.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
)

// referenceEncode renders v as the message named name. It fails if v says anything
// the schema does not let that message say: a member the message does not
// list, a code outside its list, a number or a document beyond its bound.
// Nothing of v is in the error.
func referenceEncode(name string, v any) ([]byte, error) {
	msg, err := message(name)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, errors.New("the value does not render")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return nil, errors.New("the value does not render")
	}
	if err := referenceCheckMessage(msg, tree); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return append(raw, '\n'), nil
}

func referenceCheckMessage(msg *Message, tree any) error {
	members, ok := tree.(map[string]any)
	if !ok {
		return errors.New("not an object")
	}
	for name := range members {
		if !slices.ContainsFunc(msg.Fields, func(f Field) bool { return f.Name == name }) {
			return fmt.Errorf("member %q is not in the schema", name)
		}
	}
	for i := range msg.Fields {
		field := &msg.Fields[i]
		value, present := members[field.Name]
		if !present || value == nil {
			if !field.Optional {
				return fmt.Errorf("member %q is missing", field.Name)
			}
			continue
		}
		if err := referenceCheckField(field, value); err != nil {
			return fmt.Errorf("member %q: %w", field.Name, err)
		}
	}
	return nil
}

var referenceDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func referenceCheckField(field *Field, value any) error {
	switch field.Kind {
	case KindCode:
		text, ok := value.(string)
		if !ok || !slices.Contains(field.Codes, Code(text)) {
			return errors.New("not a code of the list")
		}
	case KindFlag:
		if _, ok := value.(bool); !ok {
			return errors.New("not a flag")
		}
	case KindCounter:
		number, ok := value.(json.Number)
		if !ok {
			return errors.New("not a counter")
		}
		n, err := number.Int64()
		if err != nil || n < 0 || n > field.Max {
			return errors.New("a counter beyond its bound")
		}
	case KindDigest:
		text, ok := value.(string)
		if !ok || !referenceDigestRE.MatchString(text) {
			return errors.New("not a digest")
		}
	case KindPublic:
		text, ok := value.(string)
		if !ok {
			return errors.New("not a document")
		}
		// A document travels as base64 of its bytes, a signature or a key in
		// PEM as its own text: either way the bound is on what it decodes to
		// at most.
		size := int64(len(text))
		if decoded, err := base64.StdEncoding.DecodeString(text); err == nil {
			size = int64(len(decoded))
		}
		if size > field.Max {
			return errors.New("a document beyond its bound")
		}
	case KindSealed:
		// Ciphertext travels as base64 of its bytes, and is nothing else.
		text, ok := value.(string)
		if !ok {
			return errors.New("not sealed bytes")
		}
		sealed, err := base64.StdEncoding.DecodeString(text)
		if err != nil || int64(len(sealed)) > field.Max {
			return errors.New("sealed bytes beyond their bound")
		}
	case KindEvidence:
		// The envelope the verifiers take: a platform tag and that
		// platform's own statement, which is theirs to read.
		envelope, ok := value.(map[string]any)
		if !ok || len(envelope) != 2 {
			return errors.New("not evidence")
		}
		platform, tagged := envelope["platform"].(string)
		if _, stated := envelope["evidence"].(map[string]any); !tagged || !stated || !slices.Contains(field.Codes, Code(platform)) {
			return errors.New("not evidence")
		}
		raw, err := json.Marshal(value)
		if err != nil || int64(len(raw)) > field.Max {
			return errors.New("evidence beyond its bound")
		}
	case KindList:
		items, ok := value.([]any)
		if !ok || int64(len(items)) > field.Max {
			return errors.New("a list beyond its bound")
		}
		for _, item := range items {
			if err := referenceCheckField(field.Item, item); err != nil {
				return err
			}
		}
	case KindMessage:
		msg, err := message(field.Message)
		if err != nil {
			return err
		}
		return referenceCheckMessage(msg, value)
	default:
		return fmt.Errorf("kind %q is not one the encoder knows", field.Kind)
	}
	return nil
}

// referenceParseEnd reads a guest's last word as its launcher received it. The guest
// is not trusted to keep to the schema, so the word is held to it here: a
// word that says anything else is no word.
func referenceParseEnd(data []byte) (*End, error) {
	if len(data) > MaxEnd {
		return nil, errors.New("a last word longer than any the schema allows")
	}
	msg, err := message(MessageEnd)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return nil, errors.New("a last word that is no document")
	}
	if err := referenceCheckMessage(msg, tree); err != nil {
		return nil, fmt.Errorf("%s: %w", MessageEnd, err)
	}
	// The whole of what came is read here: more after one document fails it.
	var end End
	if err := json.Unmarshal(data, &end); err != nil {
		return nil, errors.New("a last word that is no document, or more than one")
	}
	return &end, nil
}
