#!/bin/sh
# Lance FreeRADIUS non-root (décision 0021). radiusd ne déprivilégie pas (il tourne déjà non-root) ; on vide
# user/group et redirige les répertoires inscriptibles vers un raddb recopié en /run.
# EAP-TLS : /op/tls, /op/clientca, /op/clients-*. EAP-TTLS/PAP : keytab membre en /op/keytab + env
# CNDS_RADIUS_{REALM,KDC,SPN,METHODS}.
set -e
RADDB=/run/raddb
rm -rf "$RADDB"; cp -a /etc/raddb "$RADDB"
mkdir -p "$RADDB/var/log/radius" "$RADDB/var/run/radiusd" "$RADDB/var/lib/radiusd"

RC="$RADDB/radiusd.conf"
sed -i 's/^\([[:space:]]*\)user = .*/\1#user =/; s/^\([[:space:]]*\)group = .*/\1#group =/' "$RC"
sed -i 's#^\([[:space:]]*\)logdir = .*#\1logdir = '"$RADDB"'/var/log/radius#' "$RC"
sed -i 's#^\([[:space:]]*\)run_dir = .*#\1run_dir = '"$RADDB"'/var/run/radiusd#' "$RC"
sed -i 's#^\([[:space:]]*\)db_dir = .*#\1db_dir = '"$RADDB"'#' "$RC"

EAP="$RADDB/mods-available/eap"
sed -i "s|default_eap_type = md5|default_eap_type = tls|" "$EAP"
sed -i "s|private_key_password = whatever|#private_key_password =|" "$EAP"
sed -i "s|private_key_file = .*|private_key_file = /op/tls/tls.key|" "$EAP"
sed -i "s|certificate_file = .*|certificate_file = /op/tls/tls.crt|" "$EAP"
sed -i "s|ca_file = .*|ca_file = /op/clientca/ca.crt|" "$EAP"
sed -i "s|dh_file = .*|dh_file = /etc/raddb/certs/dh-op|" "$EAP"

: > "$RADDB/clients.conf"
if [ -f /op/clients-meta/subnets ]; then
  while read -r name subnet; do
    [ -z "$name" ] && continue
    sec=$(cat "/op/clients-secret/$name/secret" 2>/dev/null) || { echo "secret manquant pour $name" >&2; exit 1; }
    printf 'client %s {\n\tipaddr = %s\n\tsecret = %s\n}\n' "$name" "$subnet" "$sec" >> "$RADDB/clients.conf"
  done < /op/clients-meta/subnets
fi

# EAP-TTLS/PAP validé par Kerberos (rlm_krb5), quand le keytab membre est présent.
case ",${CNDS_RADIUS_METHODS}," in
  *,ttls-pap,*)
    if [ -f /op/keytab/krb5.keytab ]; then
      # The realm/KDC come from /etc/krb5.conf.d/cnds.conf mounted by the operator (rlm_krb5 reads the
      # system krb5 profile, not KRB5_CONFIG).
      ln -sf ../mods-available/krb5 "$RADDB/mods-enabled/krb5"
      sed -i "s|keytab = .*|keytab = /op/keytab/krb5.keytab|; s|service_principal = .*|service_principal = ${CNDS_RADIUS_SPN}|" "$RADDB/mods-available/krb5"
      awk '
/^authorize \{$/{print; print "\tupdate control {"; print "\t\t&Auth-Type := krb5"; print "\t}"; next}
/^authenticate \{$/{print; print "\tAuth-Type krb5 {"; print "\t\tkrb5"; print "\t}"; next}
{print}
' "$RADDB/sites-enabled/inner-tunnel" > "$RADDB/it.tmp" && mv "$RADDB/it.tmp" "$RADDB/sites-enabled/inner-tunnel"
    fi
    ;;
esac

sed -i "s/destination = files/destination = stdout/" "$RADDB/radiusd.conf"
exec radiusd -d "$RADDB" -n radiusd -f -l stdout
