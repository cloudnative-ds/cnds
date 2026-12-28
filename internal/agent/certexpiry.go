package agent

import (
	"crypto/x509"
	"encoding/pem"
	"time"
)

// certNotAfter parses the first CERTIFICATE block in a PEM bundle (the leaf) and returns its NotAfter.
func certNotAfter(pemBytes []byte) (time.Time, bool) {
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return time.Time{}, false
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		return c.NotAfter, true
	}
}

// dcCertExpiries returns the NotAfter of the certificates a DC agent holds and whose expiry would break the
// domain if missed — currently the KDC PKINIT cert (smart-card/PKINIT logon). Read from the agent FS in-pod;
// no Secret read by the operator. An absent cert is simply omitted (no series).
func (a *Agent) dcCertExpiries() map[string]time.Time {
	out := map[string]time.Time{}
	if b, err := a.FS.ReadFile(pkinitDir + "/kdc.crt"); err == nil {
		if t, ok := certNotAfter(b); ok {
			out["kdc"] = t
		}
	}
	return out
}
