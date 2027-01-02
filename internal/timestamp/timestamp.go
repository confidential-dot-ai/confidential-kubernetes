// Package timestamp parses the RFC 3339 date-time strings of signed documents.
package timestamp

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

// dateTime is the RFC 3339 §5.6 date-time grammar. time.Parse alone also
// accepts one-digit fields, comma fractions and offsets such as +24:00.
var dateTime = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:)(\d{2})(\.\d+)?([Zz]|[+-]([01]\d|2[0-3]):[0-5]\d)$`)

// maxFraction is the longest fraction time.Time holds exactly.
const maxFraction = len(".123456789")

// Parse parses an RFC 3339 date-time with at most 9 fraction digits;
// time.Parse checks the remaining field ranges. A leap second, allowed only
// at 23:59:60 UTC on 30 June or 31 December, reads as the next second.
func Parse(s string) (time.Time, error) {
	m, err := match(s)
	if err != nil {
		return time.Time{}, err
	}
	if len(m[3]) > maxFraction {
		return time.Time{}, errors.New("date-time fraction is longer than 9 digits")
	}
	return parseMatch(m)
}

// ParseTruncated is Parse for a fraction of any length: it drops the digits
// past the ninth.
func ParseTruncated(s string) (time.Time, error) {
	m, err := match(s)
	if err != nil {
		return time.Time{}, err
	}
	return parseMatch(m)
}

func match(s string) ([]string, error) {
	m := dateTime.FindStringSubmatch(s)
	if m == nil {
		return nil, errors.New("not an RFC 3339 date-time")
	}
	return m, nil
}

func parseMatch(m []string) (time.Time, error) {
	leap := m[2] == "60"
	if leap {
		m[2] = "59"
	}
	t, err := time.Parse(time.RFC3339, strings.ToUpper(m[1]+m[2]+m[3]+m[4]))
	if err != nil || !leap {
		return t, err
	}
	u := t.UTC()
	_, month, day := u.Date()
	halfYearEnd := month == time.June && day == 30 || month == time.December && day == 31
	if !halfYearEnd || u.Hour() != 23 || u.Minute() != 59 {
		return time.Time{}, errors.New("second 60 is only valid at 23:59 UTC on 30 June or 31 December")
	}
	return t.Add(time.Second), nil
}
