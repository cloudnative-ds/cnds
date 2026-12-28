#!/bin/bash
# Full Samba build + run the ntp.signd torture suite (classic + extended) from mssntp-ext.
set -uxo pipefail
echo "=== deps ==="
dnf -y install 'dnf-command(builddep)' gcc git perl python3 python3-devel which findutils make \
  flex bison gawk hostname iproute procps-ng >/tmp/dnf.log 2>&1
dnf -y builddep samba >>/tmp/dnf.log 2>&1 || echo "builddep partial"
dnf -y install gnutls-devel krb5-devel jansson-devel libtasn1-devel gpgme-devel popt-devel \
  readline-devel zlib-devel libacl-devel libattr-devel perl-ExtUtils-MakeMaker \
  python3-dns e2fsprogs-devel libtevent-devel libtalloc-devel libtdb-devel libldb-devel \
  lmdb-devel socket_wrapper nss_wrapper uid_wrapper resolv_wrapper pam_wrapper \
  krb5-server krb5-workstation ldb-tools tdb-tools >>/tmp/dnf.log 2>&1 || true
cd /src
echo "=== configure (selftest, cmocka bundled pour contourner cmocka 2.0.2 de F44) ==="
./configure --enable-selftest --bundled-libraries=cmocka 2>&1 | tail -15
echo "=== make (full, incrémental sur le cache monté) ==="
make -j"$(nproc)" 2>&1 | tail -12
echo "MAKE_DONE=$?"
echo "=== make test: samba4.ntp.signd ==="
make test TESTS='samba4.ntp.signd' 2>&1 | tail -70
echo "TORTURE_DONE"
