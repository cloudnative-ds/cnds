package agent

import (
	"context"
	"strings"
	"testing"
)

func TestConfigurePKINITPrefersEnrolledCert(t *testing.T) {
	fs := memFS{
		krb5ConfPath:               []byte("[libdefaults]\n"),
		PKINITCertDir + "/kdc.crt": []byte("ENROLLED-CHAIN-PEM"),
		PKINITCertDir + "/kdc.key": []byte("ENROLLED-KEY-PEM"),
	}
	a := &Agent{Runner: &fakeRunner{created: fs}, FS: fs}
	if err := a.configurePKINIT(context.Background(), Bootstrap{PKINIT: true, Realm: "CORP.EXAMPLE.ORG", HostName: "dc-0"}); err != nil {
		t.Fatal(err)
	}
	// The CA-signed cert handed off by the enroller is copied in, not self-signed.
	if got := string(fs[pkinitDir+"/kdc.crt"]); got != "ENROLLED-CHAIN-PEM" {
		t.Errorf("kdc.crt = %q, want the enrolled chain (self-sign leaked?)", got)
	}
	if got := string(fs[pkinitDir+"/kdc.key"]); got != "ENROLLED-KEY-PEM" {
		t.Errorf("kdc.key = %q, want the enrolled key", got)
	}
	if krb := string(fs[krb5ConfPath]); !strings.Contains(krb, "enable-pkinit = yes") || !strings.Contains(krb, "FILE:"+pkinitDir+"/kdc.crt") {
		t.Errorf("krb5.conf not configured for the enrolled cert:\n%s", krb)
	}
}

func TestWriteHeimdalPKINIT(t *testing.T) {
	fs := memFS{krb5ConfPath: []byte("[libdefaults]\n\tdefault_realm = CORP.EXAMPLE\n")}
	a := &Agent{FS: fs}
	crt, key := pkinitDir+"/kdc.crt", pkinitDir+"/kdc.key"
	anchors := []string{pkinitDir + "/anchor-0.crt", pkinitDir + "/anchor-1.crt"}
	crls := []string{pkinitDir + "/crl-0.pem", pkinitDir + "/crl-1.pem"}

	if err := a.writeHeimdalPKINIT(anchors, crls); err != nil {
		t.Fatal(err)
	}
	got := string(fs[krb5ConfPath])

	for _, want := range []string{
		"[kdc]",
		"enable-pkinit = yes",
		"pkinit_identity = FILE:" + crt + "," + key,
		"pkinit_anchors = FILE:" + anchors[0],
		"pkinit_anchors = FILE:" + anchors[1],
		"pkinit_principal_in_certificate = yes", // "no" => KDC rejects the logon despite a valid cert
		"pkinit_win2k_require_binding = yes",
		"pkinit_revoke = FILE:" + crls[0], // KDC refuses a revoked logon cert (one directive per issuer CRL)
		"pkinit_revoke = FILE:" + crls[1],
	} {
		if !strings.Contains(got, want) {
			t.Errorf("krb5.conf is missing %q\n---\n%s", want, got)
		}
	}
	// Heimdal reads krb5.conf, not MIT kdc.conf: none of the MIT-only shape must leak.
	if strings.Contains(got, "pkinit_eku_checking") || strings.Contains(got, "[kdcdefaults]") {
		t.Errorf("MIT-style config leaked into krb5.conf:\n%s", got)
	}
	// The existing krb5.conf content is preserved (the block is appended, not overwriting the file).
	if !strings.Contains(got, "default_realm = CORP.EXAMPLE") {
		t.Errorf("original krb5.conf content was lost:\n%s", got)
	}

	// Idempotent: re-applying at the next boot replaces, never duplicates, the block.
	if err := a.writeHeimdalPKINIT(anchors, crls); err != nil {
		t.Fatal(err)
	}
	got2 := string(fs[krb5ConfPath])
	if n := strings.Count(got2, pkinitBegin); n != 1 {
		t.Errorf("cnds [kdc] block duplicated: %d occurrences, want 1", n)
	}
	if n := strings.Count(got2, "pkinit_revoke"); n != 2 {
		t.Errorf("pkinit_revoke directives = %d, want 2 (one per issuer CRL):\n%s", n, got2)
	}
	// No CRL configured => no pkinit_revoke line at all (PKINIT still enabled).
	if err := a.writeHeimdalPKINIT(anchors, nil); err != nil {
		t.Fatal(err)
	}
	if got3 := string(fs[krb5ConfPath]); strings.Contains(got3, "pkinit_revoke") {
		t.Errorf("pkinit_revoke written despite no CRL paths:\n%s", got3)
	}
}
