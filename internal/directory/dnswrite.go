// Native DNS registration for a restored DC, written straight to the directory over the privileged ldapi
// socket (no samba-tool / samba_dnsupdate shell-out).
//
// Why this exists: `samba-tool domain backup restore` tombstones the old DC's DNS, and a renamed restored
// DC cannot re-register over GSS-TSIG (the acceptor rejects the TSIG on the renamed principal). The old
// in-database seed rewrote the record data but left dNSTombstoned=TRUE, so the DNS server answered
// NAME_DOES_NOT_EXIST for every DC-locator SRV — a client (or a JoinFinal replica) then "cannot find a
// writable DC". Writing the records here as the SYSTEM peer on the privileged socket produces LIVE records
// (dNSTombstoned cleared) that the server serves immediately.
//
// Clean-room: LDAP writes ([RFC 4511] add/modify) of [MS-DNSP] dnsNode/dnsRecord objects; the dnsRecord
// bytes come from the verified encoder in dnsrecord.go. No Samba source is copied.
package directory

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// dnsZones resolves the DN of the realm (primary) DNS zone and the _msdcs zone from the rootDSE anchors
// (never hard-coded per domain). The realm zone lives in the DomainDnsZones partition; the _msdcs zone in
// the ForestDnsZones partition under the forest root.
func (a *LDAPI) dnsZones(realm string) (primary, msdcs string, err error) {
	r, err := a.RootDSE()
	if err != nil {
		return "", "", err
	}
	root := r.RootDomain
	if root == "" {
		root = r.Default
	}
	realm = strings.ToLower(realm)
	primary = fmt.Sprintf("DC=%s,CN=MicrosoftDNS,DC=DomainDnsZones,%s", realm, r.Default)
	msdcs = fmt.Sprintf("DC=_msdcs.%s,CN=MicrosoftDNS,DC=ForestDnsZones,%s", realm, root)
	return primary, msdcs, nil
}

// zoneSerial returns the zone's current SOA serial (for the dwSerial field of the records we write), or 1 if
// it cannot be read. LDAP replication carries the authoritative version via USN/metadata, so this value is
// not load-bearing for convergence — it only keeps the records consistent with the zone.
func (a *LDAPI) zoneSerial(zoneDN string) uint32 {
	e, ok, err := a.one("DC=@,"+zoneDN, "dnsRecord")
	if err != nil || !ok {
		return 1
	}
	for _, v := range e.Attrs["dnsrecord"] {
		b := []byte(v)
		if len(b) >= 28 && binary.LittleEndian.Uint16(b[2:]) == dnsTypeSOA {
			return binary.BigEndian.Uint32(b[24:28]) // SOA serialNo: data offset 0, big-endian
		}
	}
	return 1
}

// upsertDNSNode writes blobs as the dnsRecord value(s) of DC=<rel>,<zoneDN>, as a LIVE node: it modifies an
// existing node (replacing its records and clearing any tombstone) or adds the node if absent.
func (a *LDAPI) upsertDNSNode(zoneDN, rel string, blobs [][]byte) error {
	c, err := a.conns()
	if err != nil {
		return err
	}
	dn := fmt.Sprintf("DC=%s,%s", rel, zoneDN)
	vals := make([]string, len(blobs))
	for i, b := range blobs {
		vals[i] = string(b)
	}
	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("dnsRecord", vals)
	mod.Replace("dNSTombstoned", []string{"FALSE"})
	if err := c.Modify(mod); err == nil {
		return nil
	} else if !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		a.drop()
		return fmt.Errorf("modify %s: %w", dn, err)
	}
	add := ldap.NewAddRequest(dn, nil)
	add.Attribute("objectClass", []string{"top", "dnsNode"})
	add.Attribute("dnsRecord", vals)
	if err := c.Add(add); err != nil {
		a.drop()
		return fmt.Errorf("add %s: %w", dn, err)
	}
	return nil
}

// ncToDNSName turns a domain NC DN (DC=e2e,DC=example,DC=org) into a DNS name (e2e.example.org).
func ncToDNSName(nc string) string {
	var labels []string
	for _, p := range SplitDN(nc) {
		p = strings.TrimSpace(p)
		if len(p) > 3 && strings.EqualFold(p[:3], "DC=") {
			labels = append(labels, p[3:])
		}
	}
	return strings.Join(labels, ".")
}

// DCCount returns how many DCs (nTDSDSA objects) the forest holds. Used to tell a sole DC — the only state
// in which a DC may authoritatively (re)write the shared locator records without clobbering another DC.
func (a *LDAPI) DCCount() (int, error) {
	r, err := a.RootDSE()
	if err != nil {
		return 0, err
	}
	es, err := a.Search("CN=Sites,"+r.Config, "sub", "(objectClass=nTDSDSA)", "cn")
	if err != nil {
		return 0, err
	}
	return len(es), nil
}

// deleteDNSNode removes a dnsNode (DC=<rel>,<zoneDN>) entirely. A missing node is not an error.
func (a *LDAPI) deleteDNSNode(zoneDN, rel string) error {
	c, err := a.conns()
	if err != nil {
		return err
	}
	dn := fmt.Sprintf("DC=%s,%s", rel, zoneDN)
	if err := c.Del(ldap.NewDelRequest(dn, nil)); err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		a.drop()
		return fmt.Errorf("delete %s: %w", dn, err)
	}
	return nil
}

// UnregisterDC removes a retired DC's DNS records across the realm and _msdcs zones — the native-Go
// equivalent of `samba-tool dns cleanup`, which a normal demote / remove-other-dead-server does NOT do (it
// leaves the dead DC's A, its <dsa-guid>._msdcs CNAME, and its SRV/NS entries behind, so a surviving DC keeps
// a stale repsFrom and `drs showrepl` fails). deadHost is the retired DC's short name (e.g. restoretmp-0);
// the realm is read from the rootDSE. A node that is the dead host itself, or left with no records after
// pruning its targeted values, is deleted; shared nodes keep their other DCs' values.
func (a *LDAPI) UnregisterDC(deadHost string) error {
	r, err := a.RootDSE()
	if err != nil {
		return err
	}
	realm := ncToDNSName(r.Default)
	deadFQDN := strings.ToLower(deadHost + "." + realm)
	primary, msdcs, err := a.dnsZones(realm)
	if err != nil {
		return err
	}
	var errs []string
	for _, zoneDN := range []string{primary, msdcs} {
		entries, err := a.Search(zoneDN, "one", "(objectClass=dnsNode)", "dnsRecord", "dc")
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		for _, e := range entries {
			name := e.First("dc")
			if name == "" || name == "@" {
				continue
			}
			if strings.EqualFold(name, deadHost) { // the dead DC's own host node (A/AAAA)
				if err := a.deleteDNSNode(zoneDN, name); err != nil {
					errs = append(errs, err.Error())
				}
				continue
			}
			var keep [][]byte
			removed := false
			for _, v := range e.Attrs["dnsrecord"] {
				if _, tgt := RecordTarget([]byte(v)); tgt != "" && strings.EqualFold(strings.TrimSuffix(tgt, "."), deadFQDN) {
					removed = true
					continue
				}
				keep = append(keep, []byte(v))
			}
			if !removed {
				continue
			}
			if len(keep) == 0 {
				if err := a.deleteDNSNode(zoneDN, name); err != nil {
					errs = append(errs, err.Error())
				}
			} else if err := a.upsertDNSNode(zoneDN, name, keep); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("unregister DC %s: %s", deadHost, strings.Join(errs, "; "))
	}
	return nil
}

// RegisterOwnRecords publishes THIS DC's own, unique records: its host A (hostfqdn -> hostIP) and its
// <dsa-guid>._msdcs.<forest> CNAME. Both are per-DC nodes carrying only this DC's data, so writing them is
// safe in ANY topology, single- or multi-DC — unlike the shared locator SRV. On a restored domain a DC
// cannot self-register over GSS-TSIG, so a joined DC would otherwise be unreachable by DRS (a partner
// resolves it by its GUID CNAME -> A); publishing these over ldapi keeps inter-DC replication healthy.
func (a *LDAPI) RegisterOwnRecords(realm, hostfqdn, hostIP string) error {
	primary, msdcs, err := a.dnsZones(realm)
	if err != nil {
		return err
	}
	serial := a.zoneSerial(primary)
	const ttl = 900
	var errs []string
	if ip := net.ParseIP(hostIP); ip != nil && ip.To4() != nil {
		host, _, _ := strings.Cut(hostfqdn, ".")
		if err := a.upsertDNSNode(primary, host, [][]byte{EncodeA(ip, serial, ttl)}); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if r, err := a.RootDSE(); err == nil {
		if guid := a.dsaGUID(r.DSServiceName); guid != "" {
			if err := a.upsertDNSNode(msdcs, guid, [][]byte{EncodeCNAME(hostfqdn, serial, ttl)}); err != nil {
				errs = append(errs, err.Error())
			}
		} else {
			errs = append(errs, "dsa GUID unavailable for _msdcs CNAME")
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("register own records: %s", strings.Join(errs, "; "))
	}
	return nil
}

// RegisterDCLocator writes, as LIVE records, the DC-locator SRV set (in the realm and _msdcs zones) pointing
// at hostfqdn, the apex SOA/NS, plus this DC's own records (A + GUID CNAME). The SRV and apex are SHARED
// nodes, so this is correct only for the SOLE DC (the caller gates on that); the per-DC records go through
// RegisterOwnRecords. hostfqdn is the DC's FQDN; hostIP is its Service address. Idempotent.
func (a *LDAPI) RegisterDCLocator(realm, hostfqdn, hostIP string) error {
	primary, msdcs, err := a.dnsZones(realm)
	if err != nil {
		return err
	}
	serial := a.zoneSerial(primary)
	const ttl = 900
	var errs []string
	// Apex (@): re-point SOA mname + NS at this DC and bump the serial, so the restored (renamed) DC is the
	// authoritative name server for its own zone. The SOA survives the restore, so this is a re-point, not a
	// create. Timers match a default AD zone.
	apexSOA := EncodeSOA(hostfqdn, "hostmaster."+strings.ToLower(realm), serial+1, 900, 600, 86400, 3600, serial+1, 3600)
	apexNS := EncodeNS(hostfqdn, serial+1, ttl)
	if err := a.upsertDNSNode(primary, "@", [][]byte{apexSOA, apexNS}); err != nil {
		errs = append(errs, err.Error())
	}
	// The _msdcs forest zone needs its own apex too. `samba-tool domain backup restore` leaves it with the SOA
	// only (no NS); SAMBA_INTERNAL serves it anyway, but the BIND9_DLZ backend rejects a zone with no apex NS
	// ("zone _msdcs…: has no NS records" → "Failed to configure zone" → named crash-loops), so a restored
	// domain could not switch to bind9 — which a trust requires. Re-point the SOA + add the NS here, the same
	// apex the realm zone gets, so _msdcs is a complete, bind9-serveable zone.
	if err := a.upsertDNSNode(msdcs, "@", [][]byte{apexSOA, apexNS}); err != nil {
		errs = append(errs, err.Error())
	}
	srv := []struct {
		zone, rel string
		port      uint16
	}{
		{primary, "_ldap._tcp", 389},
		{primary, "_kerberos._tcp", 88},
		{primary, "_kerberos._udp", 88},
		{primary, "_kpasswd._tcp", 464},
		{primary, "_kpasswd._udp", 464},
		{primary, "_gc._tcp", 3268},
		{msdcs, "_ldap._tcp.dc", 389},
		{msdcs, "_kerberos._tcp.dc", 88},
		{msdcs, "_ldap._tcp.gc", 3268},
		{msdcs, "_ldap._tcp.pdc", 389},
	}
	for _, r := range srv {
		blob := EncodeSRV(0, 100, r.port, hostfqdn, serial, ttl)
		if err := a.upsertDNSNode(r.zone, r.rel, [][]byte{blob}); err != nil {
			errs = append(errs, err.Error())
		}
	}
	// This DC's own per-DC records (A + GUID CNAME).
	if err := a.RegisterOwnRecords(realm, hostfqdn, hostIP); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return fmt.Errorf("register DC locator: %s", strings.Join(errs, "; "))
	}
	return nil
}
