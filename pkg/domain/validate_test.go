package domain

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestValidateNameAccepts(t *testing.T) {
	for _, name := range []string{
		"example.com",
		"Example.COM.",
		"a.b.c.example.com",
		"localhost",
		"x-1.example.com",
		"123.example.com",
		"xn--fsqu00a.example.com",
		"*.example.com",
		"*.sub.example.com",
		strings.Repeat("a", 63) + ".example.com",
		// 4 labels of 63 + 3 dots = 255 > 253, so build exactly 253.
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61),
	} {
		if err := ValidateName(name); err != nil {
			t.Errorf("ValidateName(%q) = %v, want nil", name, err)
		}
	}
}

func TestValidateNameRejects(t *testing.T) {
	for _, name := range []string{
		"",
		".",
		"a.example.com\x00b.example.com",
		"a.example.com\x00",
		" example.com",
		"exa mple.com",
		"example.com\n",
		"a..example.com",
		".example.com",
		"example.com..",
		strings.Repeat("a", 64) + ".example.com",
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62),
		"-a.example.com",
		"a-.example.com",
		"under_score.example.com",
		"例子.example.com",
		"\u0130.example.com", // 'İ' lower-cases to an ASCII 'i' plus a combining dot
		"\u212a.example.com", // Kelvin sign lower-cases to ASCII 'k'
		"*",
		"*.",
		"*.com",
		"a*.example.com",
		"*a.example.com",
		"*.*.example.com",
		"a.*.example.com",
		"example.*",
		"1.2.3.4:443",
		"::1",
	} {
		err := ValidateName(name)
		if err == nil {
			t.Errorf("ValidateName(%q) = nil, want error", name)
			continue
		}
		if !errors.Is(err, ErrInvalidName) {
			t.Errorf("ValidateName(%q) = %v, want it to wrap ErrInvalidName", name, err)
		}
	}
}

func TestValidateNames(t *testing.T) {
	if err := ValidateNames([]string{"www.example.com", "Example.com.", "example.com"}); err != nil {
		t.Fatalf("valid set rejected: %v", err)
	}

	for name, domains := range map[string][]string{
		"empty":      nil,
		"nul member": {"a.example.com", "a.example.com\x00b.example.com"},
		"blank":      {"a.example.com", ""},
	} {
		if err := ValidateNames(domains); !errors.Is(err, ErrInvalidName) {
			t.Errorf("%s: ValidateNames(%q) = %v, want ErrInvalidName", name, domains, err)
		}
	}
}

func TestValidateNamesCountsDistinctNames(t *testing.T) {
	names := make([]string, 0, MaxNamesPerCert+1)
	for i := range MaxNamesPerCert {
		names = append(names, fmt.Sprintf("d%d.example.com", i))
	}
	if err := ValidateNames(names); err != nil {
		t.Fatalf("%d names rejected: %v", MaxNamesPerCert, err)
	}
	// Case and root-dot duplicates do not count twice.
	if err := ValidateNames(append(names, "D0.EXAMPLE.COM.")); err != nil {
		t.Fatalf("duplicate counted as a new name: %v", err)
	}
	if err := ValidateNames(append(names, "one-more.example.com")); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("%d names accepted, want ErrInvalidName", MaxNamesPerCert+1)
	}
}
