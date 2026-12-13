package tasks

import (
	"testing"
)

func TestValidForOptions(t *testing.T) {
	cases := []struct {
		args    []string
		wantLen int
		wantErr bool
	}{
		{nil, 0, false},
		{[]string{"--valid-for", "24h"}, 1, false},
		{[]string{"--valid-for", "0"}, 0, true},
		{[]string{"--valid-for", "-1h"}, 0, true},
	}
	for _, c := range cases {
		fs := newFlagSet("test")
		validFor := registerValidForFlag(fs)
		if err := fs.Parse(c.args); err != nil {
			t.Fatalf("parse %v: %v", c.args, err)
		}
		opts, err := validForOptions(fs, *validFor)
		if (err != nil) != c.wantErr {
			t.Errorf("%v: err = %v, wantErr %t", c.args, err, c.wantErr)
		}
		if len(opts) != c.wantLen {
			t.Errorf("%v: got %d options, want %d", c.args, len(opts), c.wantLen)
		}
	}
}

func TestKeyTypeFlag(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "p384"},
		{[]string{"--key-type", "p256"}, "p256"},
	} {
		fs := newFlagSet("test")
		keyType := registerKeyTypeFlag(fs)
		if err := fs.Parse(c.args); err != nil {
			t.Fatalf("parse %v: %v", c.args, err)
		}
		if *keyType != c.want {
			t.Errorf("%v: key type = %q, want %q", c.args, *keyType, c.want)
		}
		if n := len(keyTypeOptions(*keyType)); n != 1 {
			t.Errorf("%v: got %d options, want 1", c.args, n)
		}
	}
}
