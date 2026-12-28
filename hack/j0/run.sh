#!/usr/bin/env bash
# J0 — rejoue de bout en bout l'exploration de faisabilité, sans opérateur.
# usage: hack/j0/run.sh [namespace]     (KEEP=1 pour conserver le namespace)
# Prérequis : images construites (hack/build-image.sh dc|toolbox), cluster ~/.kube/remote.
set -euo pipefail
source "$(dirname "$0")/../env.sh"
kube_guard
NS=${1:-samba-j0-replay}
DC_IMAGE=$(cat "$ROOT/_build/dc.ref"); TB_IMAGE=$(cat "$ROOT/_build/toolbox.ref")
REALM=CORP.LAB.TEST; DOMAIN=corp.lab.test; BASE=DC=corp,DC=lab,DC=test
CLUSTER_DNS=$(command kubectl -n kube-system get svc rke2-coredns-rke2-coredns -o jsonpath='{.spec.clusterIP}')
FAILS=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; FAILS=$((FAILS+1)); }
# poll <timeout_s> <description> <commande...>
poll() { local t=$1 d=$2; shift 2; local s=$(date +%s)
  until "$@" >/dev/null 2>&1; do (( $(date +%s)-s > t )) && { fail "$d (délai ${t}s)"; return 0; }; sleep 2; done
  pass "$d ($(( $(date +%s)-s ))s)"; }
kx() { k -n "$NS" "$@"; }
# exec dans un pod avec le mot de passe admin passé sur stdin (jamais en argument kubectl)
adm() { local pod=$1; shift; printf '%s\n' "$PW" | kx exec -i "$pod" -- bash -c "read -r PW; $*"; }
AFF='{nodeAffinity: {requiredDuringSchedulingIgnoredDuringExecution: {nodeSelectorTerms: [{matchExpressions: [{key: kubernetes.io/hostname, operator: In, values: [master-1, master-2, master-3, workload-1, workload-2, workload-3]}]}]}}}'
SC='{allowPrivilegeEscalation: false, seccompProfile: {type: RuntimeDefault}, capabilities: {drop: [ALL], add: [CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID, NET_BIND_SERVICE, KILL]}}'
PORTS="dns-udp:53:UDP dns-tcp:53:TCP kerberos-udp:88:UDP kerberos-tcp:88:TCP epmap:135:TCP ldap:389:TCP ldap-udp:389:UDP smb:445:TCP kpasswd:464:TCP kpasswd-udp:464:UDP ldaps:636:TCP gc:3268:TCP gcs:3269:TCP $(for p in $(seq 49152 49167); do printf 'rpc-%s:%s:TCP ' $p $p; done)"

echo "== namespace $NS"
kx get ns "$NS" >/dev/null 2>&1 && { echo "namespace $NS existe déjà, arrêt"; exit 1; }
k create ns "$NS" >/dev/null
for n in 0 1; do
  cat <<EOF | kx apply -f - >/dev/null
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: corp-dc-$n}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 2Gi}}, storageClassName: ceph-block-3r}
---
apiVersion: v1
kind: Service
metadata: {name: corp-dc-$n}
spec:
  selector: {dc: corp-dc-$n}
  publishNotReadyAddresses: true
  ports:
$(for p in $PORTS; do IFS=: read -r nm pt pr <<<"$p"; echo "    - {name: $nm, port: $pt, protocol: $pr}"; done)
EOF
done
SVC0=$(kx get svc corp-dc-0 -o jsonpath='{.spec.clusterIP}'); SVC1=$(kx get svc corp-dc-1 -o jsonpath='{.spec.clusterIP}')
PW="J0-$(openssl rand -hex 12)-Aa1"
kx create secret generic corp-admin --from-literal=password="$PW" >/dev/null

dc_pod() { cat <<EOF | kx apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: corp-dc-$1, labels: {dc: corp-dc-$1}}
spec:
  hostname: corp-dc-$1
  affinity: $AFF
  dnsPolicy: None
  dnsConfig: {nameservers: [$SVC0, $CLUSTER_DNS], searches: [$DOMAIN, $NS.svc.cluster.local, svc.cluster.local, cluster.local]}
  containers: [{name: samba, image: $DC_IMAGE, securityContext: $SC, volumeMounts: [{name: data, mountPath: /var/lib/samba}]}]
  volumes: [{name: data, persistentVolumeClaim: {claimName: corp-dc-$1}}]
EOF
kx wait --for=condition=Ready pod/corp-dc-$1 --timeout=300s >/dev/null; }
listening() { kx exec "$1" -- sh -c 'ss -ltnH | grep -q ":636 "'; }
COMMON_OPTS=(
  "acl_xattr:security_acl_name = user.NTACL"
  "dns forwarder = $CLUSTER_DNS"
  "rpc server port:drsuapi = 49152"
  "rpc server dynamic port range = 49153-49167"
)
optargs() { local a=""; for o in "${COMMON_OPTS[@]}" "$@"; do a+=" --option='$o'"; done; echo "$a"; }

echo "== dc-0 : provision (${SVC0})"
dc_pod 0
adm corp-dc-0 "samba-tool domain provision --server-role=dc --use-rfc2307 --dns-backend=SAMBA_INTERNAL \
  --realm=$REALM --domain=CORP --host-name=corp-dc-0 --host-ip=$SVC0 --adminpass=\"\$PW\" \
  $(optargs "dns update command = /usr/sbin/samba_dnsupdate --current-ip=$SVC0") >/tmp/provision.log 2>&1 \
  && touch /var/lib/samba/.cnds/ready" && pass "provision dc-0" || fail "provision dc-0"
poll 180 "dc-0 écoute (636)" listening corp-dc-0

echo "== toolbox"
cat <<EOF | kx apply -f - >/dev/null
apiVersion: v1
kind: Pod
metadata: {name: toolbox}
spec:
  affinity: $AFF
  dnsPolicy: None
  dnsConfig: {nameservers: [$SVC0], searches: [$DOMAIN, $NS.svc.cluster.local, svc.cluster.local]}
  containers: [{name: toolbox, image: $TB_IMAGE}]
EOF
kx wait --for=condition=Ready pod/toolbox --timeout=300s >/dev/null
kx exec toolbox -- sh -c "printf '[libdefaults]\n default_realm = $REALM\n dns_lookup_kdc = true\n rdns = false\n' > /etc/krb5.conf"

echo "== critères mono-DC"
srv() { kx exec toolbox -- sh -c "dig +short $1 SRV | grep -q corp-dc-0.$DOMAIN"; }
srv _ldap._tcp.$DOMAIN && pass "SRV _ldap._tcp" || fail "SRV _ldap._tcp"
srv _kerberos._udp.$DOMAIN && pass "SRV _kerberos._udp" || fail "SRV _kerberos._udp"
[[ "$(kx exec toolbox -- dig +short corp-dc-0.$DOMAIN)" == "$SVC0" ]] && pass "A corp-dc-0 = IP du Service" || fail "A corp-dc-0 != IP du Service"
adm toolbox 'echo "$PW" | kinit Administrator >/dev/null' && pass "kinit Administrator" || fail "kinit Administrator"
kx exec toolbox -- sh -c "ldapsearch -Q -Y GSSAPI -H ldap://corp-dc-0.$DOMAIN -b $BASE '(sAMAccountName=Administrator)' dn | grep -q '^dn: CN=Administrator'" && pass "ldapsearch GSSAPI" || fail "ldapsearch GSSAPI"
kx exec toolbox -- sh -c "smbclient -L corp-dc-0.$DOMAIN --use-kerberos=required 2>&1 | grep -q netlogon" && pass "smbclient -L Kerberos (sysvol/netlogon)" || fail "smbclient -L"
adm corp-dc-0 "echo \"\$PW\" | kinit Administrator >/dev/null && smbclient //corp-dc-0.$DOMAIN/sysvol --use-kerberos=required -c ls >/dev/null" && pass "hairpin : SMB du DC vers sa propre IP de Service" || fail "hairpin SMB"
adm corp-dc-0 "smbclient //corp-dc-0.$DOMAIN/sysvol --use-kerberos=required -c 'mkdir $DOMAIN\\j0acl' >/dev/null && getfattr -n user.NTACL /var/lib/samba/sysvol/$DOMAIN/j0acl >/dev/null" && pass "ACL NT stockée en user.NTACL sans privilège" || fail "user.NTACL"

echo "== dc-1 : join (${SVC1})"
dc_pod 1
adm corp-dc-1 "samba-tool domain join $DOMAIN DC -U Administrator --password=\"\$PW\" --server=corp-dc-0.$DOMAIN --dns-backend=SAMBA_INTERNAL \
  $(optargs "netbios name = CORP-DC-1" "idmap_ldb:use rfc2307 = yes" "dns update command = /usr/sbin/samba_dnsupdate --current-ip=$SVC1") >/tmp/join.log 2>&1" \
  && pass "join dc-1" || fail "join dc-1"
# join enregistre l'IP du pod : la remplacer par celle du Service avant le premier démarrage
POD1=$(kx get pod corp-dc-1 -o jsonpath='{.status.podIP}')
adm corp-dc-1 "samba-tool dns update corp-dc-0.$DOMAIN $DOMAIN corp-dc-1 A $POD1 $SVC1 -U Administrator --password=\"\$PW\" >/dev/null" && pass "A corp-dc-1 : IP du pod -> IP du Service" || fail "correction A corp-dc-1"
# SYSVOL : idmap.ldb puis données, depuis le PDC emulator, avant le premier démarrage
kx exec corp-dc-0 -- sh -c 'tdbbackup -s .xfer /var/lib/samba/private/idmap.ldb && cat /var/lib/samba/private/idmap.ldb.xfer; rm -f /var/lib/samba/private/idmap.ldb.xfer' \
  | kx exec -i corp-dc-1 -- sh -c 'cat > /var/lib/samba/private/idmap.ldb.new && mv /var/lib/samba/private/idmap.ldb.new /var/lib/samba/private/idmap.ldb'
sysvol_sync() {
  kx exec corp-dc-0 -- tar -C /var/lib/samba/sysvol --xattrs --xattrs-include='*' --acls -cf - . \
  | kx exec -i corp-dc-1 -- sh -c 'd=/var/lib/samba/.cnds/sysvol-in; rm -rf $d; mkdir -p $d && tar -C $d --xattrs --xattrs-include="*" --acls -xf - && rsync -aAX --delete $d/ /var/lib/samba/sysvol/ && rm -rf $d'
}
sysvol_sync && pass "SYSVOL copié (tar xattrs+ACL via exec, rsync --delete)" || fail "SYSVOL"
kx exec corp-dc-1 -- touch /var/lib/samba/.cnds/ready
poll 180 "dc-1 écoute (636)" listening corp-dc-1
[[ "$(kx exec toolbox -- dig +short corp-dc-1.$DOMAIN)" == "$SVC1" ]] && pass "A corp-dc-1 = IP du Service après samba_dnsupdate" || fail "A corp-dc-1"
adm corp-dc-0 "samba-tool drs kcc corp-dc-0.$DOMAIN -U Administrator --password=\"\$PW\" >/dev/null"
adm corp-dc-1 "samba-tool drs kcc corp-dc-1.$DOMAIN -U Administrator --password=\"\$PW\" >/dev/null"

echo "== réplication"
links_ok() { adm "$1" 'samba-tool drs showrepl --json -U Administrator --password="$PW" 2>/dev/null' | python3 -I -c '
import json,sys; d=json.load(sys.stdin); r=d["repsFrom"]
sys.exit(0 if len(r)>=5 and all(x["consecutive failures"]==0 and x["last success"]!="NTTIME(0)" for x in r) else 1)'; }
NCS="$BASE CN=Configuration,$BASE CN=Schema,CN=Configuration,$BASE DC=DomainDnsZones,$BASE DC=ForestDnsZones,$BASE"
replicate_now() { adm "$1" "for nc in $NCS; do samba-tool drs replicate --add-ref $1 $2 \$nc -U Administrator --password=\"\$PW\" >/dev/null || exit 1; done" && links_ok "$1"; }
poll 120 "dc-1 : 5 partitions entrantes saines" links_ok corp-dc-1
poll 120 "dc-0 : 5 partitions entrantes saines (replicate --add-ref)" replicate_now corp-dc-0 corp-dc-1
refs_ok() { adm "$1" 'samba-tool drs showrepl --json -U Administrator --password="$PW" 2>/dev/null' | python3 -I -c '
import json,sys; d=json.load(sys.stdin); sys.exit(0 if len(d["repsTo"])>=5 else 1)'; }
poll 60 "dc-1 notifie dc-0 (5 repsTo)" refs_ok corp-dc-1
poll 60 "dc-0 notifie dc-1 (5 repsTo)" refs_ok corp-dc-0
adm corp-dc-0 "samba-tool user add j0a 'Pr0be-\$RANDOM-xY' -H ldap://corp-dc-0.$DOMAIN -U Administrator --password=\"\$PW\" >/dev/null"
poll 60 "utilisateur créé sur dc-0 visible sur dc-1" kx exec corp-dc-1 -- samba-tool user show j0a
adm corp-dc-1 "samba-tool user add j0b 'Pr0be-\$RANDOM-xY' -H ldap://corp-dc-1.$DOMAIN -U Administrator --password=\"\$PW\" >/dev/null"
poll 60 "utilisateur créé sur dc-1 visible sur dc-0" kx exec corp-dc-0 -- samba-tool user show j0b

[[ "${STOP_AT:-}" == repl ]] && { echo "STOP_AT=repl"; exit $(( FAILS > 0 )); }
echo "== SYSVOL : cohérence des ACL"
acl_sum() { kx exec "$1" -- sh -c 'cd /var/lib/samba/sysvol && find . | LC_ALL=C sort | while read -r f; do printf "%s %s %s\n" "$f" "$(getfacl -nc "$f" 2>/dev/null | md5sum)" "$(getfattr -n user.NTACL --only-values "$f" 2>/dev/null | md5sum)"; done | md5sum'; }
sysvol_sync
[[ "$(acl_sum corp-dc-0)" == "$(acl_sum corp-dc-1)" ]] && pass "ACL POSIX et NT identiques dc-0/dc-1" || fail "ACL SYSVOL divergentes"
kx exec toolbox -- sh -c "smbcacls //corp-dc-1.$DOMAIN/sysvol $DOMAIN/j0acl --use-kerberos=required | grep -q 'BUILTIN.Administrators:ALLOWED'" && pass "ACL lue en SMB sur dc-1" || fail "ACL SMB dc-1"

echo "== FSMO après redémarrage du détenteur (port DRSUAPI fixe + nouvel essai)"
kx delete pod corp-dc-0 --wait >/dev/null; dc_pod 0; poll 180 "dc-0 redémarré écoute" listening corp-dc-0
[[ "$(kx exec corp-dc-0 -- sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb -s base -b $BASE objectSid 2>/dev/null | grep ^objectSid")" == *S-1-5-21-* ]] && pass "même base après redémarrage (pas de reprovision)" || fail "base dc-0"
xfer() { adm corp-dc-1 "samba-tool fsmo transfer --role=all -H ldap://corp-dc-1.$DOMAIN -U Administrator --password=\"\$PW\" 2>&1; samba-tool fsmo show -H ldap://corp-dc-1.$DOMAIN -U Administrator --password=\"\$PW\" 2>/dev/null | grep -c CORP-DC-1 | grep -qx 7"; }
poll 120 "7 rôles FSMO transférés vers dc-1" xfer

echo "== demote dc-1 (rôles renvoyés vers dc-0 d'abord)"
back() { adm corp-dc-0 "samba-tool fsmo transfer --role=all -H ldap://corp-dc-0.$DOMAIN -U Administrator --password=\"\$PW\" 2>&1; samba-tool fsmo show -H ldap://corp-dc-0.$DOMAIN -U Administrator --password=\"\$PW\" 2>/dev/null | grep -c CORP-DC-0 | grep -qx 7"; }
poll 120 "7 rôles FSMO revenus sur dc-0" back
adm corp-dc-1 "samba-tool domain demote -H ldap://corp-dc-1.$DOMAIN -U Administrator --password=\"\$PW\" >/dev/null 2>&1" && pass "demote dc-1" || fail "demote dc-1"
[[ -z "$(kx exec toolbox -- dig +short corp-dc-1.$DOMAIN)" ]] && pass "A corp-dc-1 retiré" || fail "A corp-dc-1 encore présent"
kx exec toolbox -- sh -c "dig +short _ldap._tcp.$DOMAIN SRV | grep -q corp-dc-1" && fail "SRV corp-dc-1 encore présent" || pass "SRV corp-dc-1 retiré"
kx exec toolbox -- sh -c "ldapsearch -Q -Y GSSAPI -H ldap://corp-dc-0.$DOMAIN -b 'OU=Domain Controllers,$BASE' cn | grep -q 'cn: CORP-DC-1'" && fail "CORP-DC-1 encore dans l'OU" || pass "CORP-DC-1 absent de l'OU Domain Controllers"

echo "== sécurité : aucun pod sur un nœud interdit"
bad=$(kx get pods -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' | grep -vxE "$(echo $ALLOWED_NODES | tr ' ' '|')" || true)
[[ -z "$bad" ]] && pass "placement" || fail "pods sur: $bad"

echo; echo "== résultat : $FAILS échec(s)"
[[ "${KEEP:-0}" == 1 ]] || k delete ns "$NS" --wait=false >/dev/null
exit $(( FAILS > 0 ))
