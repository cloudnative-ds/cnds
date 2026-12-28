#!/bin/sh
# Federation gateway (roadmap V13): slapd carries SEARCH upstream over SASL/GSSAPI on 389 (localhost-only
# listener on 1389), and the Go front answers the IdP on :3389 — relaying search to slapd and validating
# user-password binds by Kerberos AS-REQ (see gateway/).
set -eu

: "${BIND_PRINCIPAL:?BIND_PRINCIPAL required (service account, e.g. fedbind)}"
export KRB5_KTNAME="${KRB5_KTNAME:-/etc/ldapgw-kt/krb5.keytab}"
export KRB5CCNAME="${KRB5CCNAME:-/run/slapd/krb5cc}"
export KRB5_CONFIG="${KRB5_CONFIG:-/etc/ldapgw/krb5.conf}"

# Ticket for slapd's upstream GSSAPI bind (search path). Retry briefly (Q-11): the DC/KDC may not be
# reachable the instant the pod starts, and a transient "kinit: Resource temporarily unavailable" would
# otherwise trip `set -e`, crash the container and make K8s restart the whole pod in a boot loop.
i=0
until kinit -k -t "$KRB5_KTNAME" "$BIND_PRINCIPAL"; do
  i=$((i + 1))
  [ "$i" -ge 30 ] && { echo "ldapgw: kinit still failing after $i tries, giving up" >&2; exit 1; }
  echo "ldapgw: kinit not ready (try $i), retrying in 2s" >&2
  sleep 2
done
echo "ldapgw: kinit OK for $BIND_PRINCIPAL"
( while :; do
    sleep "${KINIT_RENEW_SECONDS:-1800}"
    kinit -k -t "$KRB5_KTNAME" "$BIND_PRINCIPAL" || echo "ldapgw: kinit renewal failed" >&2
  done ) &

# Render the runtime slapd.conf with the rootpw as a hash, never the cleartext (S-16): the password is
# written to a 0600 file (pod-local tmpfs, never argv) and passed to tools by file (slappasswd -T, ldapsearch
# -y). The {SSHA} hash is base64, so it has no '#', '&' or '\' — safe to splice with sed, unlike the raw
# password, which broke on those characters.
umask 077
printf '%s' "${GW_SLAPD_BIND_PASSWORD}" > /run/slapd/rootpw
roothash=$(slappasswd -T /run/slapd/rootpw)
sed "s#__ROOTPW__#${roothash}#" /etc/ldapgw/slapd.conf > /run/slapd/slapd.conf

# slapd: search backend, bound to localhost so only the Go front reaches it.
slapd -d "${SLAPD_DEBUG:-0}" -h "ldap://127.0.0.1:1389/" -f /run/slapd/slapd.conf &

# Wait until the whole search chain is live (front -> slapd -> Samba) before starting the front, which
# self-tests the upstream on boot and would otherwise exit.
i=0
until ldapsearch -x -H ldap://127.0.0.1:1389 -D "$GW_SLAPD_BIND_DN" -y /run/slapd/rootpw \
        -b "$GW_USER_BASE_DN" -s base "(objectclass=*)" dn >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -ge 60 ] && { echo "ldapgw: slapd not ready after 60s" >&2; exit 1; }
  sleep 1
done
echo "ldapgw: slapd ready on 127.0.0.1:1389"

exec /usr/local/bin/ldapgw-front
