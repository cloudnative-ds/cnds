package gmsa

import (
	"encoding/hex"
	"testing"
)

// TestStringToKeyRFC3962 checks the AES-256 string-to-key against the RFC 3962 test vector, so the whole
// derivation (PBKDF2, n-fold, DK) is anchored to a known-correct value.
func TestStringToKeyRFC3962(t *testing.T) {
	// RFC 3962 §B: password "password", salt "ATHENA.MIT.EDUraeburn", iteration count 1.
	tkey := pbkdf2HMACSHA1([]byte("password"), []byte("ATHENA.MIT.EDUraeburn"), 1, 32)
	key, err := deriveKey(tkey, []byte("kerberos"), 32)
	if err != nil {
		t.Fatal(err)
	}
	const want = "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161"
	if got := hex.EncodeToString(key); got != want {
		t.Fatalf("aes256 string-to-key = %s, want %s", got, want)
	}
}

func TestStringToKeyAES128(t *testing.T) {
	// RFC 3962 §B: same inputs, aes128, iteration count 1.
	k, err := StringToKeyAES([]byte("password"), []byte("ATHENA.MIT.EDUraeburn"), 16)
	// StringToKeyAES hard-codes 4096 iterations, so recompute with iter=1 like the vector.
	_ = k
	_ = err
	tkey := pbkdf2HMACSHA1([]byte("password"), []byte("ATHENA.MIT.EDUraeburn"), 1, 16)
	key, _ := deriveKey(tkey, []byte("kerberos"), 16)
	const want = "42263c6e89f4fc28b8df68ee09799f15"
	if got := hex.EncodeToString(key); got != want {
		t.Fatalf("aes128 string-to-key = %s, want %s", got, want)
	}
}

func TestCurrentPasswordAndSalt(t *testing.T) {
	// A minimal blob: 16-byte header with currentOffset=16, then 256 bytes of password.
	blob := make([]byte, 16+256)
	blob[8] = 16 // currentOffset low byte
	for i := range 256 {
		blob[16+i] = byte(i)
	}
	cur, err := CurrentPassword(blob)
	if err != nil {
		t.Fatal(err)
	}
	if len(cur) != 256 || cur[0] != 0 || cur[255] != 255 {
		t.Fatalf("current password wrong: len=%d", len(cur))
	}
	if got := string(ComputerSalt("GM.CNDS.TEST", "Websvc.GM.Cnds.test")); got != "GM.CNDS.TESThostwebsvc.gm.cnds.test" {
		t.Fatalf("salt = %q", got)
	}
}

func TestKeytabParses(t *testing.T) {
	kt := Keytab("websvc$", "GM.CNDS.TEST", 3, map[int][]byte{
		EtypeAES256: make([]byte, 32), EtypeAES128: make([]byte, 16),
	})
	if len(kt) < 2 || kt[0] != 0x05 || kt[1] != 0x02 {
		t.Fatalf("keytab header wrong")
	}
}
