package controller

import (
	"testing"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

func TestRestorePlan(t *testing.T) {
	tru := true
	fls := false
	cases := []struct {
		name        string
		restored    string
		original    *bool
		origSet     string
		wantSet     string
		wantReclaim bool
		wantErr     bool
	}{
		{"reclaim original name (dance)", "", &tru, "dc", "dc", true, false},
		{"reclaim with custom original set", "", &tru, "mydc", "mydc", true, false},
		{"fast restore under a new name", "restored", nil, "dc", "restored", false, false},
		{"fast restore, original false", "newdc", &fls, "dc", "newdc", false, false},
		{"refuse: restoredDCName == backup's name without flag", "dc", nil, "dc", "", false, true},
		{"refuse: restoredDCName == backup's name, flag false", "dc", &fls, "dc", "", false, true},
		{"refuse: neither set", "", nil, "dc", "", false, true},
		{"refuse: neither set, flag false", "", &fls, "dc", "", false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sdr := &sambav1.SambaDomainRestore{}
			sdr.Spec.RestoredDCName = c.restored
			sdr.Spec.RestoreOriginalDCName = c.original
			set, reclaim, errMsg := restorePlan(sdr, c.origSet)
			if c.wantErr {
				if errMsg == "" {
					t.Fatalf("want refusal, got set=%q reclaim=%v", set, reclaim)
				}
				return
			}
			if errMsg != "" {
				t.Fatalf("unexpected refusal: %s", errMsg)
			}
			if set != c.wantSet || reclaim != c.wantReclaim {
				t.Errorf("got set=%q reclaim=%v, want set=%q reclaim=%v", set, reclaim, c.wantSet, c.wantReclaim)
			}
		})
	}
}
