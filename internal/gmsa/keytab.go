// Package gmsa turns a Group Managed Service Account's managed password into a Kerberos keytab, entirely on
// Linux. The recipe is validated end-to-end (kinit -k yields a TGT) against a Samba AD DC:
//   - the current password is MSDS-MANAGEDPASSWORD_BLOB[currentOffset : +256] (MD4 of it is the NT hash);
//   - for AES keys the password bytes are current.decode("utf-16-le", replace).encode("utf-8");
//   - the salt is the computer form <REALM>host<dnsHostName>, as the KDC advertises in ETYPE-INFO2;
//   - keys are RFC 3962 aes256-cts/aes128-cts string-to-key, written into a keytab with the account's kvno.
package gmsa

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Enctypes written into the keytab.
const (
	EtypeAES256 = 18
	EtypeAES128 = 17
)

// pbkdf2HMACSHA1 is RFC 2898 PBKDF2 with HMAC-SHA1 (the PRF used by RFC 3962 AES string-to-key).
func pbkdf2HMACSHA1(password, salt []byte, iter, keyLen int) []byte {
	h := sha1.New
	hLen := sha1.Size
	numBlocks := (keyLen + hLen - 1) / hLen
	var dk []byte
	buf := make([]byte, 4)
	for block := 1; block <= numBlocks; block++ {
		prf := hmac.New(h, password)
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf, uint32(block))
		prf.Write(buf)
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(nil)
			for i := range t {
				t[i] ^= u[i]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// nfold implements the RFC 3961 n-fold of data to nbytes.
func nfold(data []byte, nbytes int) []byte {
	inbits := len(data) * 8
	out := make([]int, nbytes)
	gcd := func(a, b int) int {
		for b != 0 {
			a, b = b, a%b
		}
		return a
	}
	lcm := len(data) * nbytes / gcd(len(data), nbytes)
	for i := lcm - 1; i >= 0; i-- {
		msbit := (((inbits - 1) + (((inbits + 13) * (i / len(data))) + ((len(data) - (i % len(data))) * 8))) % inbits)
		b := int(((uint16(data[(len(data)-1-(msbit/8))%len(data)]) << 8) |
			uint16(data[(len(data)-(msbit/8))%len(data)])) >> ((uint(msbit) % 8) + 1) & 0xff)
		pos := i % nbytes
		s := out[pos] + b
		out[pos] = s & 0xff
		carry := s >> 8
		k := pos
		for carry != 0 {
			k = (k - 1 + nbytes) % nbytes
			s = out[k] + carry
			out[k] = s & 0xff
			carry = s >> 8
		}
	}
	res := make([]byte, nbytes)
	for i, v := range out {
		res[i] = byte(v)
	}
	return res
}

// deriveKey is the RFC 3961 DK/DR derivation for AES-CTS (the cipher reduces to ECB for a single block).
func deriveKey(baseKey, constant []byte, keyBytes int) ([]byte, error) {
	block, err := aes.NewCipher(baseKey)
	if err != nil {
		return nil, err
	}
	in := nfold(constant, 16)
	var out []byte
	for len(out) < keyBytes {
		block.Encrypt(in, in)
		out = append(out, in...)
	}
	return out[:keyBytes], nil
}

// StringToKeyAES derives an AES key (RFC 3962) from password and salt.
func StringToKeyAES(password, salt []byte, keyBytes int) ([]byte, error) {
	tkey := pbkdf2HMACSHA1(password, salt, 4096, keyBytes)
	return deriveKey(tkey, []byte("kerberos"), keyBytes)
}

// AESPassword converts the raw UTF-16LE managed password to the bytes AD uses for AES string-to-key: decode
// as UTF-16LE replacing invalid units with U+FFFD, then UTF-8. (The NT hash uses the raw bytes instead.)
func AESPassword(raw []byte) []byte {
	u16 := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		u16 = append(u16, uint16(raw[i])|uint16(raw[i+1])<<8)
	}
	runes := utf16.Decode(u16) // lone surrogates become U+FFFD, matching Python errors="replace"
	var b bytes.Buffer
	tmp := make([]byte, utf8.UTFMax)
	for _, r := range runes {
		b.Write(tmp[:utf8.EncodeRune(tmp, r)])
	}
	return b.Bytes()
}

// CurrentPassword extracts the 256-byte current password from an MSDS-MANAGEDPASSWORD_BLOB.
func CurrentPassword(blob []byte) ([]byte, error) {
	if len(blob) < 16 {
		return nil, fmt.Errorf("managed password blob too short (%d bytes)", len(blob))
	}
	off := int(binary.LittleEndian.Uint16(blob[8:10]))
	if off+256 > len(blob) {
		return nil, fmt.Errorf("current password offset %d out of range (blob %d)", off, len(blob))
	}
	return blob[off : off+256], nil
}

// ComputerSalt is the AES salt AD uses for a computer/gMSA account: <REALM>host<dnsHostName lower-cased>.
func ComputerSalt(realm, dnsHostName string) []byte {
	return []byte(realm + "host" + lower(dnsHostName))
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// Keytab builds a keytab (file format 0x0502) for principal@realm with the given keys and kvno.
func Keytab(principal, realm string, kvno int, keys map[int][]byte) []byte {
	var out bytes.Buffer
	out.Write([]byte{0x05, 0x02})
	kd := func(s []byte) []byte {
		h := make([]byte, 2, 2+len(s))
		binary.BigEndian.PutUint16(h, uint16(len(s)))
		return append(h, s...)
	}
	now := uint32(time.Now().Unix())
	for _, etype := range []int{EtypeAES256, EtypeAES128} {
		key, ok := keys[etype]
		if !ok {
			continue
		}
		var e bytes.Buffer
		_ = binary.Write(&e, binary.BigEndian, uint16(1)) // one component
		e.Write(kd([]byte(realm)))
		e.Write(kd([]byte(principal)))
		_ = binary.Write(&e, binary.BigEndian, uint32(1)) // KRB5_NT_PRINCIPAL
		_ = binary.Write(&e, binary.BigEndian, now)
		e.WriteByte(byte(kvno))
		_ = binary.Write(&e, binary.BigEndian, uint16(etype))
		e.Write(kd(key))
		_ = binary.Write(&e, binary.BigEndian, uint32(kvno))
		_ = binary.Write(&out, binary.BigEndian, uint32(e.Len()))
		out.Write(e.Bytes())
	}
	return out.Bytes()
}
