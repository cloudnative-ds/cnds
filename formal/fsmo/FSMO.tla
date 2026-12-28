---------------------------- MODULE FSMO ----------------------------
(***************************************************************************)
(* Modèle du transfert / seize d'un rôle FSMO en multi-DC (CNDS).          *)
(*                                                                         *)
(* Propriété de sûreté : jamais deux contrôleurs VIVANTS ne croient tenir  *)
(* le même rôle FSMO (pas de split-brain).                                 *)
(*                                                                         *)
(* La règle ADR 0022 « pas de seize automatique » est modélisée par        *)
(* `Seize` : on ne peut saisir un rôle que sur un propriétaire MORT.       *)
(* Le contrôle négatif `BuggySeize` (activé par AllowUnsafeSeize) autorise *)
(* la saisie sur un propriétaire PARTITIONNÉ — donc vivant et injoignable, *)
(* incapable de relâcher le rôle : TLC doit alors trouver un split-brain.  *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    DCs,              \* ensemble des contrôleurs, p.ex. {d1, d2, d3}
    AllowUnsafeSeize  \* BOOLEAN : active la saisie buguée (contrôle négatif)

VARIABLES
    status,  \* status[d] \in {"up", "part", "dead"}
    owner    \* owner[d] \in BOOLEAN : d croit-il tenir le rôle ?

vars == <<status, owner>>

Status == {"up", "part", "dead"}
Alive(d) == status[d] # "dead"   \* un DC partitionné est vivant (il agit de son côté)

TypeOK ==
    /\ status \in [DCs -> Status]
    /\ owner  \in [DCs -> BOOLEAN]

(* Au départ : tous les DC sont up, et exactement un DC tient le rôle. *)
Init ==
    /\ status = [d \in DCs |-> "up"]
    /\ \E h \in DCs : owner = [d \in DCs |-> d = h]

(* --- transitions d'état d'un DC --- *)
Partition(d) == status[d] = "up"   /\ status' = [status EXCEPT ![d] = "part"] /\ UNCHANGED owner
Heal(d)      == status[d] = "part" /\ status' = [status EXCEPT ![d] = "up"]   /\ UNCHANGED owner
Fail(d)      == status[d] # "dead" /\ status' = [status EXCEPT ![d] = "dead"] /\ UNCHANGED owner

(* Transfert gracieux a -> b : les deux up (l'ancien propriétaire est      *)
(* joignable et relâche). C'est le seul chemin « normal ».                 *)
Transfer(a, b) ==
    /\ a # b
    /\ owner[a] /\ ~owner[b]
    /\ status[a] = "up" /\ status[b] = "up"
    /\ owner' = [owner EXCEPT ![a] = FALSE, ![b] = TRUE]
    /\ UNCHANGED status

(* Seize sûr (ADR 0022) : uniquement sur un propriétaire MORT ; b est up.  *)
Seize(b) ==
    /\ ~owner[b] /\ status[b] = "up"
    /\ \E a \in DCs :
         /\ a # b /\ owner[a] /\ status[a] = "dead"
         /\ owner' = [owner EXCEPT ![a] = FALSE, ![b] = TRUE]
    /\ UNCHANGED status

(* Seize bugué (contrôle négatif) : saisie sur un propriétaire PARTITIONNÉ. *)
(* Il est vivant et injoignable, donc ne relâche pas : owner[a] reste vrai. *)
BuggySeize(b) ==
    /\ ~owner[b] /\ status[b] = "up"
    /\ \E a \in DCs :
         /\ a # b /\ owner[a] /\ status[a] = "part"
         /\ owner' = [owner EXCEPT ![b] = TRUE]
    /\ UNCHANGED status

Next ==
    \/ \E d \in DCs : Partition(d) \/ Heal(d) \/ Fail(d)
    \/ \E a, b \in DCs : Transfer(a, b)
    \/ \E b \in DCs : Seize(b)
    \/ (AllowUnsafeSeize /\ \E b \in DCs : BuggySeize(b))

Spec == Init /\ [][Next]_vars

(* Sûreté : au plus un DC vivant croit tenir le rôle. *)
NoSplitBrain == Cardinality({d \in DCs : owner[d] /\ Alive(d)}) <= 1
=============================================================================
