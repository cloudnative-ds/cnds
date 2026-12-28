# Preuves formelles CNDS

Vérification des protocoles critiques : model-checking borné (**TLC**) et preuve machine-checkée non bornée (**TLAPS**).

On ne prouve pas la cryptographie (PKINIT, cosign, TLS) ni Samba/Kerberos eux-mêmes : ce sont des primitives amont. On prouve la **logique propre à CNDS**.

## FSMO — pas de split-brain

`fsmo/FSMO.tla` modélise le transfert et la saisie (seize) d'un rôle FSMO en multi-DC. Propriété de sûreté `NoSplitBrain` : jamais deux contrôleurs vivants ne croient tenir le même rôle.

- `FSMO_Safe.cfg` — règle « saisie uniquement sur un propriétaire **mort** » → l'invariant tient sur tout l'espace d'états.
- `FSMO_Unsafe.cfg` — seize **bugué** (sur un propriétaire partitionné, donc vivant) → TLC produit un contre-exemple. C'est le contrôle négatif : il prouve que le checker détecterait la faute.

### Rejouer (TLC)

Prérequis : `podman`, et `tla2tools.jar` dans `fsmo/` :

```bash
gh release download -R tlaplus/tlaplus -p tla2tools.jar -D formal/fsmo
./formal/fsmo/check.sh
```

### Preuve TLAPS (non bornée)

`fsmo/FSMO_proof.tla` prouve le théorème `Spec => []NoSplitBrain` par invariant inductif (`IInv` : `owner` est l'indicatrice d'exactement un DC). C'est vrai pour **tout nombre de DC** et tout état atteignable, pas seulement une configuration finie. **108 obligations**, toutes déchargées par le backend SMT (Isabelle non requis).

Installer TLAPS une fois (hors repo, ~145 Mo, embarque les prouveurs) :

```bash
gh release download -R tlaplus/tlapm 202210041448 -p 'tlaps-1.5.0-x86_64-linux-gnu-inst.bin'
podman run --rm -v "$PWD/tlaps-1.5.0-x86_64-linux-gnu-inst.bin":/i.bin:Z \
  -v "$HOME/cnds-tlaps":/opt/tlaps:Z docker.io/library/ubuntu:22.04 \
  bash -c 'cp /i.bin /tmp/i && chmod +x /tmp/i && /tmp/i -d /opt/tlaps'
```

Puis rejouer la preuve :

```bash
./formal/fsmo/prove.sh
```

### Lien avec le modèle Go

`internal/fsmomodel` contient un explorateur d'états borné en Go (rapide, exécuté en CI). La spec TLA+ + la preuve TLAPS en sont la version standard, auditable et non bornée : elles le remplacent comme référence formelle.

## Restauration orchestrée — complétion propre

`restore/Restore.tla` modélise la machine à états de `SambaDomainRestore` (`internal/controller/restore_controller.go`) et ses deux modes : `fast` (spec.restoredDCName, restore direct sous un nouveau nom), `reclaim` (spec.restoreOriginalDCName, ballet temp → join → transfert FSMO → demote), `refused` (choix invalide). Sûreté `Safety` :

- `CleanComplete` — on n'atteint `Completed` qu'avec les données convergées, et en reclaim seulement **après** FSMO sur le DC final **et** retrait du temporaire (pas de complétion prématurée, pas de DC orphelin, pas de FSMO en double).
- `FastNoTemp` — le mode fast ne crée jamais de DC temporaire. `RefusedNoRestore` — le mode refused ne restaure jamais rien. `FSMObeforeDemote` — le temporaire n'est retiré qu'après le transfert FSMO.
- Vivacité `Terminates` — la restauration atteint toujours `Completed` ou `Failed`.

`Restore_{fast,reclaim,refused}.cfg` → Safety + Terminates tiennent. `Restore_Unsafe.cfg` (contrôle négatif : un raccourci qui complète sans DC final) → TLC viole `CleanComplete`, prouvant que l'invariant est porteur.

```bash
gh release download -R tlaplus/tlaplus -p tla2tools.jar -D formal/restore
./formal/restore/check.sh
```
