package main

import (
	"testing"
	"time"
)

func TestParseKeepSuperseded(t *testing.T) {
	cases := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"", 0, false},
		{"90d", 90 * 24 * time.Hour, false},
		{"12w", 12 * 7 * 24 * time.Hour, false},
		{"720h", 720 * time.Hour, false},
		{"30", 30 * 24 * time.Hour, false}, // bare number = days
		{" 45d ", 45 * 24 * time.Hour, false},
		{"abc", 0, true},
		{"-5d", 0, true},
	}
	for _, c := range cases {
		got, err := parseKeepSuperseded(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("%q: expected error, got %v", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: unexpected error %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("%q: got %v, want %v", c.in, got, c.want)
		}
	}
}
