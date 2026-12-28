#!/bin/bash
# Build Marcel Ritter's test_mssntp_ext cmocka test from the mssntp-ext Samba branch.
set -uxo pipefail
echo "=== deps ==="
dnf -y install 'dnf-command(builddep)' gcc git perl python3 python3-devel which findutils make flex bison gawk >/tmp/dnf.log 2>&1
dnf -y builddep samba >>/tmp/dnf.log 2>&1 || echo "builddep partial (continuing)"
# bundled-lib / explicit deps that builddep sometimes misses
dnf -y install gnutls-devel krb5-devel jansson-devel libtasn1-devel gpgme-devel popt-devel \
  readline-devel zlib-devel libacl-devel libattr-devel perl-ExtUtils-MakeMaker \
  python3-dns e2fsprogs-devel libtevent-devel libtalloc-devel libtdb-devel libldb-devel \
  lmdb-devel >>/tmp/dnf.log 2>&1 || true
cd /src
echo "=== configure (selftest) ==="
./configure --enable-selftest 2>&1 | tail -25
echo "=== build cible test_mssntp_ext ==="
export PYTHONHASHSEED=1
python3 ./buildtools/bin/waf build --targets=test_mssntp_ext -j"$(nproc)" 2>&1 | tail -30
echo "=== localise le binaire ==="
find bin -name 'test_mssntp_ext' 2>/dev/null
echo "=== RUN cmocka ==="
B=$(find bin -name 'test_mssntp_ext' 2>/dev/null | head -1)
if [ -n "$B" ]; then "$B"; echo "EXIT=$?"; else echo "BINARY-NOT-BUILT"; fi
