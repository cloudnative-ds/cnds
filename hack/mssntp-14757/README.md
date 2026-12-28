# MS-SNTP ExtendedAuthenticator (Samba bug #14757) — validation

Reproduction et confirmation d'interop de la correction de **Marcel Ritter** pour
l'[extended authenticator MS-SNTP](https://bugzilla.samba.org/show_bug.cgi?id=14757)
(NTP signé pour clients Windows en DFL ≥ 2012), faites avec cnds sur un cluster de test.

> Rien posté upstream. Anonymiser (registry/domaines) avant tout partage.

## Branches testées
- Samba : `gitlab.com/linuxrrze/samba@mssntp-ext` (base **4.26.0pre1**), commit `4e1fdf7` *(s4:ntp_signd: implement SIGN_TO_CLIENT_EXT)*
- chrony : `gitlab.com/linuxrrze/chrony@mssntp-ext`, commit `c735199` *(test: add ntp_signd unit test)*

## Récupérer les sources

Les Containerfiles font un `COPY` d'un checkout local des deux branches. Ces checkouts (≈ 451 Mo
pour Samba, ≈ 4 Mo pour chrony) sont **volontairement gitignorés** — on ne vendorise pas des arbres
tiers dans ce dépôt. Clonez-les à côté avant de builder :

```bash
git clone https://gitlab.com/linuxrrze/samba.git  samba-mssntp  && git -C samba-mssntp  checkout 4e1fdf7
git clone https://gitlab.com/linuxrrze/chrony.git chrony-mssntp && git -C chrony-mssntp checkout c735199
```

## Résultats (Fedora 44)
| Stage | Test | Résultat |
|---|---|---|
| A | cmocka `samba.unittests.mssntp_ext` (helpers SP800-108 + HMAC-SHA512) | **6/6** (dont KAT) |
| B | torture `samba4.ntp.signd` (classique + `test_ntp_signd_ext`) via selftest | **ALL OK** (2 tests) |
| C | interop réelle : client Windows NT5DS, domaine Samba **DFL 2016** | **sync OK** ; `ntp_signd: Signed ExtendedAuthenticator response` |

## Pièges rencontrés (utiles pour reproduire)
1. **cmocka 2.0.2** (Fedora 44) casse le build du test `heimdal_unwrap_des` → configurer avec `--bundled-libraries=ALL`.
2. **chrony `--enable-ntp-signd` est OPT-IN** (sinon la build affiche `-SIGND` et chrony droppe les requêtes MS-SNTP). `bison` requis pour générer `getdate.c`.
3. Install Samba FHS (`--prefix=/usr --enable-fhs`) casse l'usrmerge → `samba` atterrit dans `/usr/sbin` hors du PATH par défaut → ajouter `/usr/sbin` au `ENV PATH` de l'image.
4. Digest podman local ≠ digest registry → prendre le digest via `skopeo inspect docker://…`.
5. Monter un domaine Samba existant en FL 2016 : `ad dc functional level = 2016` (smb.conf) + `samba-tool domain schemaupgrade --schema=2019` + `functionalprep --function-level=2016` + `domain level raise`.

## Fichiers
- `Containerfile.dc` — **image DC de prod** (`COPY samba-mssntp`) : Samba 4.26pre1 patché + bind9/DLZ, multi-stage, poussée comme `cnds/dc` et injectée par l'opérateur.
- `Containerfile.chrony` — **image chrony dédiée** (`COPY chrony-mssntp`) : sidecar NTP signé MS-SNTP, distroless, poussée comme `cnds/chrony` (`CNDS_CHRONY_IMAGE`). Sans elle, le DC retombe sur le `chronyd -x` de l'image DC qui daemonize → CrashLoop.
- `Containerfile.patched-dc` — variante de validation (Samba 4.26pre1 + chrony `--enable-ntp-signd`), multi-stage, drop-in pour l'opérateur.
- `Containerfile.rodc-overlay` — overlay RODC (patch `join.py` Kerberos).
- `build-mssntp.sh` — build + run du test cmocka (Stage A).
- `build-torture.sh` — build complet + torture `samba4.ntp.signd` (Stage B).

Voir aussi la mémoire projet `ces-kerberos` et `dc-ntp-serving-gap`.
