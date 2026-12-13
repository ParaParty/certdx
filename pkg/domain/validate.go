package domain

import (
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidName is returned (or wrapped) when a requested name is not a
// syntactically valid DNS name for a certificate. Callers can branch with
// errors.Is to answer it as a bad request.
var ErrInvalidName = errors.New("invalid domain name")

// MaxNamesPerCert is the most distinct names one certificate request may
// carry. It matches the 100-SAN limit of Let's Encrypt.
const MaxNamesPerCert = 100

const (
	maxNameLength  = 253
	maxLabelLength = 63
)

// ValidateName reports whether name is a DNS name certdx may request a
// certificate for. name must be ASCII; it is then checked after the case
// and root-dot normalization Canonical applies:
//
//   - at most 253 characters, made of dot-separated labels of 1 to 63
//     characters;
//   - labels use only a-z, 0-9 and '-', and do not start or end with '-'
//     (internationalized names must be given in their xn-- form);
//   - a wildcard is only allowed as the whole first label ("*.example.com"),
//     followed by at least two labels.
//
// Anything else, including NUL bytes, whitespace and empty labels, is
// rejected with an error wrapping ErrInvalidName.
func ValidateName(name string) error {
	// Checked on the raw input: Unicode lower-casing would turn some
	// non-ASCII letters (U+0130 'İ', U+212A Kelvin sign) into ASCII ones.
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			return fmt.Errorf("%w: %q is not ASCII; use the xn-- form of internationalized names", ErrInvalidName, name)
		}
	}
	n := normalizeName(name)
	if n == "" {
		return fmt.Errorf("%w: empty name", ErrInvalidName)
	}
	if len(n) > maxNameLength {
		return fmt.Errorf("%w: %q is longer than %d characters", ErrInvalidName, n, maxNameLength)
	}

	labels := strings.Split(n, ".")
	if labels[0] == "*" {
		if len(labels) < 3 {
			return fmt.Errorf("%w: wildcard %q needs at least two labels after \"*.\"", ErrInvalidName, n)
		}
		labels = labels[1:]
	}
	for _, label := range labels {
		if err := validateLabel(label); err != nil {
			return fmt.Errorf("%w: %q: %s", ErrInvalidName, n, err)
		}
	}
	return nil
}

func validateLabel(label string) error {
	if label == "" {
		return errors.New("empty label")
	}
	if len(label) > maxLabelLength {
		return fmt.Errorf("label longer than %d characters", maxLabelLength)
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return errors.New("label starts or ends with '-'")
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-') {
			return fmt.Errorf("character %q not allowed", c)
		}
	}
	return nil
}

// ValidateNames validates every name with ValidateName and requires at
// least one and at most MaxNamesPerCert distinct names once canonicalized.
func ValidateNames(domains []string) error {
	for _, d := range domains {
		if err := ValidateName(d); err != nil {
			return err
		}
	}
	switch n := len(Canonical(domains)); {
	case n == 0:
		return fmt.Errorf("%w: no names", ErrInvalidName)
	case n > MaxNamesPerCert:
		return fmt.Errorf("%w: %d names, at most %d allowed", ErrInvalidName, n, MaxNamesPerCert)
	}
	return nil
}
