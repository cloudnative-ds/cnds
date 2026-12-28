// DNS record wire-format for AD-integrated DNS, encoded natively in Go.
//
// AD stores each DNS record in the dnsRecord attribute of a dnsNode object (in the DomainDnsZones /
// ForestDnsZones application partitions) as a dnsp_DnssrvRpcRecord blob. We encode that blob here so the
// agent can register a restored DC's own locator records (A + SRV, plus the zone apex SOA/NS) by writing
// them straight to the directory over the privileged ldapi socket — producing LIVE records, instead of
// shelling samba_dnsupdate (GSS-TSIG, which fails on a renamed restored DC) or leaving the records
// tombstoned (what the old in-DB seed did: dns_replace rewrote the data but never cleared dNSTombstoned,
// so the DNS server answered NAME_DOES_NOT_EXIST and clients could not find the DC).
//
// Clean-room / provenance: the on-disk layout is the public [MS-DNSP] 2.3.2.2 (DNS_RPC_RECORD) /
// 2.2.2.2.4.x record data; the field offsets and the counted-name form were confirmed by decoding real
// blobs from a live DC (see dnsrecord_test.go, which pins the encoder byte-for-byte). No Samba source is
// copied — this is original encoding logic.
package directory

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

// DNS record types we emit (a subset of [MS-DNSP] 2.2.2.1.1 DNS_RECORD_TYPE).
const (
	dnsTypeA     = 0x0001
	dnsTypeNS    = 0x0002
	dnsTypeCNAME = 0x0005
	dnsTypeSOA   = 0x0006
	dnsTypeSRV   = 0x0021
)

// dnsRankZone marks a record authoritative for a zone held by this server ([MS-DNSP] 2.2.2.1.2,
// DNS_RANK_ZONE = 0xF0) — what a DC's own locator records carry.
const dnsRankZone = 0xF0

// recordHeader builds the 24-byte dnsp_DnssrvRpcRecord header. dwTtlSeconds is big-endian (the one
// big-endian field in an otherwise little-endian structure); dwTimeStamp is 0, i.e. a static record that
// never ages out (DC-locator records must not be scavenged).
func recordHeader(dataLen int, wType uint16, serial, ttl uint32) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b[0:], uint16(dataLen))
	binary.LittleEndian.PutUint16(b[2:], wType)
	b[4] = 5 // version
	b[5] = dnsRankZone
	// b[6:8] wFlags = 0
	binary.LittleEndian.PutUint32(b[8:], serial)
	binary.BigEndian.PutUint32(b[12:], ttl) // TTL is big-endian
	// b[16:20] dwReserved = 0
	// b[20:24] dwTimeStamp = 0 (static)
	return b
}

// encodeName encodes a FQDN in the counted dnsp_name form used inside record data: a total-byte-count
// octet, a label-count octet, then each label length-prefixed, ending with a 0 octet.
func encodeName(fqdn string) []byte {
	fqdn = strings.TrimSuffix(fqdn, ".")
	labels := strings.Split(fqdn, ".")
	body := make([]byte, 0, len(fqdn)+len(labels)+1)
	for _, l := range labels {
		body = append(body, byte(len(l)))
		body = append(body, l...)
	}
	body = append(body, 0x00)
	out := make([]byte, 0, len(body)+2)
	out = append(out, byte(len(body)), byte(len(labels)))
	return append(out, body...)
}

// EncodeA encodes an A record (IPv4) blob.
func EncodeA(ip net.IP, serial, ttl uint32) []byte {
	v4 := ip.To4()
	return append(recordHeader(len(v4), dnsTypeA, serial, ttl), v4...)
}

// EncodeSRV encodes an SRV record blob (priority, weight, port, target FQDN). The three 16-bit fields are
// BIG-endian in the stored record (DNS network byte order), unlike the little-endian header integers —
// confirmed empirically (a little-endian port 389 was served as 34049 = 0x8501).
func EncodeSRV(priority, weight, port uint16, target string, serial, ttl uint32) []byte {
	name := encodeName(target)
	data := make([]byte, 6, 6+len(name))
	binary.BigEndian.PutUint16(data[0:], priority)
	binary.BigEndian.PutUint16(data[2:], weight)
	binary.BigEndian.PutUint16(data[4:], port)
	data = append(data, name...)
	return append(recordHeader(len(data), dnsTypeSRV, serial, ttl), data...)
}

// EncodeNS encodes an NS record blob (the authoritative name-server FQDN).
func EncodeNS(host string, serial, ttl uint32) []byte {
	name := encodeName(host)
	return append(recordHeader(len(name), dnsTypeNS, serial, ttl), name...)
}

// EncodeCNAME encodes a CNAME record blob (the canonical target FQDN). Same wire shape as NS: a single
// counted name. Used for a DC's <ntds-dsa-guid>._msdcs.<forest> alias, which DRS resolves to locate a
// replication partner by GUID.
func EncodeCNAME(target string, serial, ttl uint32) []byte {
	name := encodeName(target)
	return append(recordHeader(len(name), dnsTypeCNAME, serial, ttl), name...)
}

// decodeName reads a counted dnsp_name (cchLen, labelCount, length-prefixed labels, trailing 0) back into a
// dotted FQDN. The inverse of encodeName; used to tell whether a record points at a given host.
func decodeName(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	i := 2 // skip cchLen, labelCount
	var labels []string
	for i < len(b) && b[i] != 0 {
		l := int(b[i])
		i++
		if i+l > len(b) {
			break
		}
		labels = append(labels, string(b[i:i+l]))
		i += l
	}
	return strings.Join(labels, ".")
}

// RecordTarget decodes a dnsRecord blob and returns its type and, for the types whose data is a single name
// (SRV/CNAME/NS), the target FQDN it points at (empty for other types). Used by the dead-DC DNS cleanup to
// find records that reference a retired DC.
func RecordTarget(blob []byte) (wType uint16, target string) {
	if len(blob) < 24 {
		return 0, ""
	}
	wType = binary.LittleEndian.Uint16(blob[2:])
	data := blob[24:]
	switch wType {
	case dnsTypeCNAME, dnsTypeNS:
		return wType, decodeName(data)
	case dnsTypeSRV:
		if len(data) < 6 {
			return wType, ""
		}
		return wType, decodeName(data[6:]) // after priority/weight/port
	}
	return wType, ""
}

// GUIDString formats a 16-byte objectGUID (as LDAP returns it) into the dashed string Microsoft uses in
// DNS, with the first three groups little-endian and the last two big-endian ([MS-DTYP] 2.3.4.2).
func GUIDString(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

// EncodeSOA encodes an SOA record blob. The five timers (serial, refresh, retry, expire, minimum) are
// big-endian; primaryNS and responsible party follow as counted names.
func EncodeSOA(primaryNS, admin string, soaSerial, refresh, retry, expire, minimum, serial, ttl uint32) []byte {
	pn := encodeName(primaryNS)
	ad := encodeName(admin)
	data := make([]byte, 20, 20+len(pn)+len(ad))
	binary.BigEndian.PutUint32(data[0:], soaSerial)
	binary.BigEndian.PutUint32(data[4:], refresh)
	binary.BigEndian.PutUint32(data[8:], retry)
	binary.BigEndian.PutUint32(data[12:], expire)
	binary.BigEndian.PutUint32(data[16:], minimum)
	data = append(data, pn...)
	data = append(data, ad...)
	return append(recordHeader(len(data), dnsTypeSOA, serial, ttl), data...)
}
