------------------------- MODULE FSMO_proof -------------------------
(***************************************************************************)
(* Preuve TLAPS (non bornée) de la sûreté FSMO sous la règle ADR 0022.     *)
(*                                                                         *)
(* Invariant inductif IInv : `owner` est l'indicatrice d'EXACTEMENT un DC. *)
(* Toute action qui modifie `owner` (Transfer, Seize) fait un TRUE->FALSE  *)
(* et un FALSE->TRUE : le détenteur unique se déplace, il reste unique.    *)
(* Un unique détenteur implique au plus un détenteur vivant : NoSplitBrain.*)
(*                                                                         *)
(* Le seize bugué poserait un second TRUE sans effacer le premier ; il est *)
(* exclu par l'hypothèse de configuration sûre AllowUnsafeSeize = FALSE.   *)
(***************************************************************************)
EXTENDS FSMO, FiniteSetTheorems, TLAPS

ASSUME SafeCfg == AllowUnsafeSeize = FALSE

(* Invariant inductif : owner = indicatrice d'un unique h. *)
IInv ==
    /\ status \in [DCs -> Status]
    /\ owner  \in [DCs -> BOOLEAN]
    /\ \E h \in DCs : owner = [d \in DCs |-> d = h]

LEMMA InitIInv == Init => IInv
    BY DEF Init, IInv, Status

LEMMA StepIInv == IInv /\ [Next]_vars => IInv'
    <1> SUFFICES ASSUME IInv, [Next]_vars PROVE IInv'
        OBVIOUS
    <1>1. PICK h \in DCs : owner = [d \in DCs |-> d = h]
        BY DEF IInv
    <1>2. CASE Next
        <2>1. CASE \E d \in DCs : Partition(d) \/ Heal(d) \/ Fail(d)
            <3>1. PICK d \in DCs : Partition(d) \/ Heal(d) \/ Fail(d)  BY <2>1
            <3>2. UNCHANGED owner  BY <3>1 DEF Partition, Heal, Fail
            <3>3. status' \in [DCs -> Status]
                BY <3>1 DEF Partition, Heal, Fail, IInv, Status
            <3>. QED  BY <3>2, <3>3, <1>1 DEF IInv
        <2>2. CASE \E a, b \in DCs : Transfer(a, b)
            <3>1. PICK a, b \in DCs : Transfer(a, b)  BY <2>2
            <3>2. /\ a \in DCs /\ b \in DCs
                  /\ owner[a] /\ ~owner[b] /\ a # b
                  /\ status' = status
                BY <3>1 DEF Transfer
            <3>3. a = h /\ b # h  BY <1>1, <3>2
            <3>4. owner' = [d \in DCs |-> d = b]
                <4>1. owner' = [owner EXCEPT ![a] = FALSE, ![b] = TRUE]
                    BY <3>1 DEF Transfer
                <4>2. owner \in [DCs -> BOOLEAN]  BY DEF IInv
                <4>3. owner' \in [DCs -> BOOLEAN]  BY <4>1, <4>2, <3>2
                <4>4. \A d \in DCs : owner'[d] = (d = b)
                    BY <4>1, <4>2, <3>2, <1>1, <3>3
                <4>. QED  BY <4>3, <4>4
            <3>5. status' \in [DCs -> Status]  BY <3>2 DEF IInv
            <3>. QED  BY <3>4, <3>5, <3>2 DEF IInv
        <2>3. CASE \E b \in DCs : Seize(b)
            <3>1. PICK b \in DCs : Seize(b)  BY <2>3
            <3>2. PICK a \in DCs :
                       /\ a # b /\ owner[a] /\ status[a] = "dead"
                       /\ owner' = [owner EXCEPT ![a] = FALSE, ![b] = TRUE]
                BY <3>1 DEF Seize
            <3>3. ~owner[b] /\ status' = status  BY <3>1 DEF Seize
            <3>4. a = h /\ b # h  BY <1>1, <3>2, <3>3
            <3>5. owner' = [d \in DCs |-> d = b]
                <4>2. owner \in [DCs -> BOOLEAN]  BY DEF IInv
                <4>3. owner' \in [DCs -> BOOLEAN]  BY <3>2, <4>2
                <4>4. \A d \in DCs : owner'[d] = (d = b)
                    BY <3>2, <4>2, <1>1, <3>4
                <4>. QED  BY <4>3, <4>4
            <3>6. status' \in [DCs -> Status]  BY <3>3 DEF IInv
            <3>. QED  BY <3>5, <3>6, <3>1 DEF IInv
        <2>4. CASE AllowUnsafeSeize /\ \E b \in DCs : BuggySeize(b)
            BY <2>4, SafeCfg
        <2>. QED  BY <1>2, <2>1, <2>2, <2>3, <2>4 DEF Next
    <1>3. CASE UNCHANGED vars
        BY <1>1, <1>3 DEF IInv, vars
    <1>. QED  BY <1>2, <1>3

LEMMA IInvSafe == IInv => NoSplitBrain
    <1> SUFFICES ASSUME IInv PROVE NoSplitBrain
        OBVIOUS
    <1>1. PICK h \in DCs : owner = [d \in DCs |-> d = h]
        BY DEF IInv
    <1>2. {d \in DCs : owner[d] /\ Alive(d)} \subseteq {h}
        BY <1>1
    <1>3. Cardinality({d \in DCs : owner[d] /\ Alive(d)}) <= 1
        <2>1. IsFiniteSet({h}) /\ Cardinality({h}) = 1  BY FS_Singleton
        <2>. QED  BY <1>2, <2>1, FS_Subset
    <1>. QED  BY <1>3 DEF NoSplitBrain

THEOREM Safety == Spec => []NoSplitBrain
    <1>1. Init => IInv                  BY InitIInv
    <1>2. IInv /\ [Next]_vars => IInv'  BY StepIInv
    <1>3. IInv => NoSplitBrain          BY IInvSafe
    <1>. QED  BY <1>1, <1>2, <1>3, PTL DEF Spec
=============================================================================
