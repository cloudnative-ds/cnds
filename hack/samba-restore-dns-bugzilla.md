# Bugzilla draft — `domain backup restore` (online) leaves the restored DC with no usable DNS

**Component:** Samba — tool: `samba-tool domain backup restore` / `samba_dnsupdate`
**Version observed:** 4.26.0pre1-GIT (development). Not verified against a released version — likely older too, since the behaviour is in the restore code path, not version-specific.
**Severity:** normal (functional: a restored DC is not discoverable by SRV and cannot be replicated to, until DNS is repaired by hand).

## Summary

Restoring a domain from an **online** backup (`samba-tool domain backup online`) with
`samba-tool domain backup restore --newservername=<new>` produces a DC whose DNS cannot
self-register: the restore removes the **old** DC's records (including the zone NS) but does
**not** register any records for the **new** server, and `samba_dnsupdate` then aborts because
the zone has no NS record to locate a writable DNS server. The restored DC serves LDAP/KDC
locally, but no client can find it via SRV discovery and no additional DC can be joined to it.

## Steps to reproduce

On a single-DC domain `EXAMPLE.TEST` whose DC is `dc1`:

```sh
# 1. Online backup
samba-tool domain backup online --server=dc1.example.test --targetdir=/backup -UAdministrator

# 2. Restore under a NEW server name (newservername is mandatory)
samba-tool domain backup restore \
    --backup-file=/backup/samba-backup-*.tar.bz2 \
    --targetdir=/var/lib/samba --newservername=dc2 --host-ip=<ip>

# 3. Start Samba from the restored directory, then let it register its DNS
samba_dnsupdate --all-names --verbose
```

## Actual result

`samba_dnsupdate` aborts while locating the writable DNS server:

```
Traceback (most recent call last):
  File ".../samba_dnsupdate", line ... in <module>
  File ".../samba_dnsupdate", line ... in get_credentials
  File ".../samba_dnsupdate", line ... in get_krb5_rw_dns_server
  File ".../samba_dnsupdate", line ... in get_possible_rw_dns_server
  File ".../samba_dnsupdate", line ... in check_one_dns_name
  ...
dns.resolver.NoAnswer: The DNS response does not contain an answer to the question: example.test. IN NS
```

Inspecting the restored zone: the apex `@` of `example.test` (and of `_msdcs.example.test`)
has no NS record, and the SOA's `mname` still names the removed DC (`dc1`). There is no A/SRV
for `dc2`. `net ads testjoin` reports *"No logon servers are currently available"* and
`samba-tool drs showrepl` fails, because the DC cannot locate a KDC via the (now absent) SRV
records either.

## Expected result

After a restore, the restored DC should have a self-consistent zone — at minimum an apex NS
pointing at the new DC and a corrected SOA — so that `samba_dnsupdate` can register the rest
of the DC's records (A, SRV, CNAME) on first start, exactly as a freshly provisioned DC does.

## Analysis

Reading the restore path (dev branch, Nov 2026):

- `domain backup restore` removes the old DCs with `remove_dc` / `remove_dns_references(...,
  remove_dns_names=True)`, which deletes the old DC's NS, A, CNAME, PTR and SRV records — but
  **not** the SOA (whose `mname` keeps naming the old DC).
- It registers DNS for the new server **only for a `rename` backup**: `register_dns_zone()`
  (the sole consumer of `--host-ip`) is not called on the `online` restore path. So an online
  restore ends with a zone that has no NS and no records for the new DC.
- `samba_dnsupdate`'s `get_krb5_rw_dns_server()` → `get_possible_rw_dns_server()` →
  `check_one_dns_name()` resolves `<zone> IN NS` to find the writable server and raises
  `dns.resolver.NoAnswer` when there is none, aborting before any record is written. This is a
  bootstrap deadlock: the one record it needs to proceed (the NS) is one it would otherwise
  create itself.

The machine account itself is intact after restore (`secrets.ldb` holds the new server's
account with a key version matching `sam.ldb`), so this is purely a DNS-seeding gap, not a
credentials problem.

## Suggested fix

Call the new DC's DNS registration on the **online** restore path too (not only for `rename`),
i.e. seed the zone apex (SOA with the new `mname`, NS → new DC) and the new DC's A, as
`register_dns_zone()` already does. Equivalently, make `samba_dnsupdate` tolerate a missing
apex NS by falling back to the local server instead of aborting.

## Workaround (what we do)

Before first start of the restored DC, seed the apex of the domain and `_msdcs` zones locally
(system session, no auth) with `SamDB.dns_replace`:

```python
from samba.samdb import SamDB
from samba.auth import system_session
from samba.param import LoadParm
from samba.provision.sambadns import NSRecord, SOARecord
from samba.dcerpc import dnsp

lp = LoadParm(); lp.load("/var/lib/samba/etc/smb.conf")
samdb = SamDB(session_info=system_session(), lp=lp)
for zone in ("example.test", "_msdcs.example.test"):
    _, recs = samdb.dns_lookup(zone)
    serial = max([r.data.serial + 1 for r in recs if r.wType == dnsp.DNS_TYPE_SOA] + [1])
    samdb.dns_replace(zone, [SOARecord("dc2.example.test", "hostmaster.example.test", serial=serial),
                             NSRecord("dc2.example.test", serial=serial)])
```

`samba_dnsupdate` then registers all the DC's records normally. Note: the
`add_dc_domain_records` / `add_dc_msdcs_records` helpers cannot be used for this — their
`samdb.add` calls fail on the apex nodes, which already exist in the restored zone;
`dns_replace` (as `remove_dc` uses) updates them in place.

Also required for the GSS-TSIG updates to run at all: the `nsupdate` binary (bind-utils /
dnsutils) must be installed — `samba_dnsupdate` shells out to it, and without it the RPC
fallback is used, which a hardened DC (`ntlm auth = disabled`) rejects. (This is a packaging
concern, independent of the bug below; mentioned only so neither it nor the krb5.conf is
blamed for the NS-absence symptom.)

## Before filing (TODO — not yet done)

This draft was observed on a **self-built 4.26.0pre1-GIT** inside a Kubernetes operator. Both
will be the first things contested, so before filing:

1. **Search bugzilla.samba.org** for an existing report (not yet done).
2. **Reproduce on a released version** (e.g. 4.25.x) or current master, in a plain VM, with the
   `samba-tool` sequence above — not through the operator. The repro is already operator-free;
   it needs re-running on a stock build.
3. Run it with **`nsupdate` installed** and a **clean `krb5.conf`** (pinned KDC, no stale
   `[domain_realm]`), so the report isolates the single defect: *the online restore leaves the
   zone without an NS and `samba_dnsupdate` cannot bootstrap from it.* The "remove the NS by
   hand → `samba_dnsupdate` raises `NoAnswer … IN NS`" experiment demonstrates the
   `samba_dnsupdate` half; the backup/restore sequence must be shown to reach that same state.
4. Confirmed: the machine identity is coherent after restore, so no credentials angle muddies
   the report.
