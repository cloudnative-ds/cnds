---------------------------- MODULE Restore ----------------------------
(***************************************************************************)
(* Modèle de la machine à états de la restauration orchestrée              *)
(* (SambaDomainRestore, CNDS) — internal/controller/restore_controller.go. *)
(*                                                                         *)
(* Deux modes, choisis par le spec :                                       *)
(*   "fast"    (spec.restoredDCName) : restaure DIRECTEMENT un DC sous un   *)
(*             nouveau nom — pas de DC temporaire, pas de bascule.          *)
(*   "reclaim" (spec.restoreOriginalDCName) : ballet — restaure sur un DC   *)
(*             temporaire, joint le DC final sous le nom d'origine,         *)
(*             transfère les FSMO, puis rétrograde le temporaire.           *)
(*   "refused" : choix ambigu / collision de nom -> Failed, SANS restaurer. *)
(*                                                                         *)
(* Sûreté vérifiée (INVARIANT Safety) :                                    *)
(*   CleanComplete    : on n'atteint `Completed` qu'une fois les invariants *)
(*       du mode tenus : données convergées ; en reclaim, FSMO sur le DC    *)
(*       final ET temporaire retiré. Pas de complétion prématurée, pas de   *)
(*       DC temporaire laissé derrière, pas de FSMO en double (ADR 0022).   *)
(*   FastNoTemp       : le mode fast ne crée JAMAIS de DC temporaire.        *)
(*   RefusedNoRestore : le mode refused ne restaure JAMAIS rien.            *)
(*   FSMObeforeDemote : (reclaim) le temporaire n'est retiré qu'APRÈS le     *)
(*       transfert des FSMO — jamais de fenêtre sans détenteur.             *)
(*                                                                         *)
(* Vivacité (PROPERTY Terminates) : la restauration atteint toujours        *)
(* `Completed` ou `Failed`.                                                 *)
(*                                                                         *)
(* Le contrôle négatif `AllowPrematureComplete` (cfg Unsafe) autorise la    *)
(* complétion en reclaim SANS transfert FSMO ni retrait du temporaire :     *)
(* TLC doit alors violer CleanComplete — ce qui prouve que l'invariant est  *)
(* porteur et que le gating de la vraie machine à états est nécessaire.     *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    Mode,                   \* "fast" | "reclaim" | "refused"
    AllowPrematureComplete  \* BOOLEAN : contrôle négatif (complétion non gardée)

Phases == {"Pending","FetchKit","RestoreTemp","JoinFinal","Replicate",
           "TransferFSMO","VerifyFinal","DemoteTemp","Completed","Failed"}

VARIABLES
    phase,      \* phase courante (status.phase)
    kit,        \* kit (manifests) matérialisé in-cluster ?
    tempUp,     \* DC temporaire restauré et convergé ?        (reclaim)
    finalUp,    \* DC final (ou le DC du mode fast) convergé ?
    fsmoFinal,  \* FSMO transférés sur le DC final ?           (reclaim)
    tempGone,   \* DC temporaire rétrogradé ?                  (reclaim)
    applied     \* CR du kit ré-appliqués ?

vars == <<phase, kit, tempUp, finalUp, fsmoFinal, tempGone, applied>>

TypeOK ==
    /\ phase \in Phases
    /\ kit \in BOOLEAN /\ tempUp \in BOOLEAN /\ finalUp \in BOOLEAN
    /\ fsmoFinal \in BOOLEAN /\ tempGone \in BOOLEAN /\ applied \in BOOLEAN

Init ==
    /\ phase = "Pending"
    /\ kit = FALSE /\ tempUp = FALSE /\ finalUp = FALSE
    /\ fsmoFinal = FALSE /\ tempGone = FALSE /\ applied = FALSE

(* Depuis Pending : refus immédiat si le choix est invalide, sinon fetch du kit. *)
StartRefused ==
    /\ phase = "Pending" /\ Mode = "refused"
    /\ phase' = "Failed"
    /\ UNCHANGED <<kit, tempUp, finalUp, fsmoFinal, tempGone, applied>>
StartOK ==
    /\ phase = "Pending" /\ Mode \in {"fast","reclaim"}
    /\ phase' = "FetchKit"
    /\ UNCHANGED <<kit, tempUp, finalUp, fsmoFinal, tempGone, applied>>

FetchKit ==
    /\ phase = "FetchKit"
    /\ kit' = TRUE /\ phase' = "RestoreTemp"
    /\ UNCHANGED <<tempUp, finalUp, fsmoFinal, tempGone, applied>>

(* RestoreTemp. En fast, CE DC (nouveau nom) EST le permanent -> on finalise dès qu'il *)
(* a convergé. En reclaim, c'est le DC temporaire -> on passe au join.                  *)
RestoreTempFast ==
    /\ phase = "RestoreTemp" /\ Mode = "fast" /\ kit
    /\ finalUp' = TRUE /\ applied' = TRUE /\ phase' = "Completed"
    /\ UNCHANGED <<kit, tempUp, fsmoFinal, tempGone>>
RestoreTempReclaim ==
    /\ phase = "RestoreTemp" /\ Mode = "reclaim" /\ kit
    /\ tempUp' = TRUE /\ phase' = "JoinFinal"
    /\ UNCHANGED <<kit, finalUp, fsmoFinal, tempGone, applied>>

(* On n'avance qu'une fois la convergence réelle atteinte (modélise l'attente du gate). *)
JoinFinal ==
    /\ phase = "JoinFinal" /\ tempUp
    /\ finalUp' = TRUE /\ phase' = "Replicate"
    /\ UNCHANGED <<kit, tempUp, fsmoFinal, tempGone, applied>>
Replicate ==
    /\ phase = "Replicate" /\ finalUp
    /\ phase' = "TransferFSMO"
    /\ UNCHANGED <<kit, tempUp, finalUp, fsmoFinal, tempGone, applied>>
TransferFSMO ==
    /\ phase = "TransferFSMO" /\ finalUp
    /\ fsmoFinal' = TRUE /\ phase' = "VerifyFinal"
    /\ UNCHANGED <<kit, tempUp, finalUp, tempGone, applied>>
VerifyFinal ==
    /\ phase = "VerifyFinal" /\ finalUp /\ fsmoFinal
    /\ phase' = "DemoteTemp"
    /\ UNCHANGED <<kit, tempUp, finalUp, fsmoFinal, tempGone, applied>>
(* Le temporaire n'est retiré qu'APRÈS le transfert FSMO (garde). *)
DemoteTemp ==
    /\ phase = "DemoteTemp" /\ fsmoFinal
    /\ tempGone' = TRUE /\ applied' = TRUE /\ phase' = "Completed"
    /\ UNCHANGED <<kit, tempUp, finalUp, fsmoFinal>>

(* Contrôle négatif : un raccourci bugué qui, en reclaim, complète dès RestoreTemp SANS *)
(* avoir joint le DC final ni déplacé les FSMO -> doit violer CleanComplete (finalUp).  *)
BuggyShortcut ==
    /\ AllowPrematureComplete
    /\ phase = "RestoreTemp" /\ Mode = "reclaim" /\ kit
    /\ phase' = "Completed"
    /\ UNCHANGED <<kit, tempUp, finalUp, fsmoFinal, tempGone, applied>>

RealNext ==
    \/ StartRefused \/ StartOK \/ FetchKit
    \/ RestoreTempFast \/ RestoreTempReclaim
    \/ JoinFinal \/ Replicate \/ TransferFSMO \/ VerifyFinal \/ DemoteTemp
    \/ BuggyShortcut

Terminal == phase \in {"Completed","Failed"}
Next == RealNext \/ (Terminal /\ UNCHANGED vars)

Spec == Init /\ [][Next]_vars /\ WF_vars(RealNext)

(* --- Sûreté --- *)
CleanComplete ==
    (phase = "Completed") =>
        /\ finalUp /\ applied
        /\ (Mode = "reclaim" => (fsmoFinal /\ tempGone))
FastNoTemp ==
    (Mode = "fast") => (tempUp = FALSE /\ tempGone = FALSE /\ fsmoFinal = FALSE)
RefusedNoRestore ==
    (Mode = "refused") => (kit = FALSE /\ finalUp = FALSE /\ phase \in {"Pending","Failed"})
FSMObeforeDemote ==
    tempGone => fsmoFinal   \* on ne retire le temp qu'après avoir déplacé les FSMO

Safety == TypeOK /\ CleanComplete /\ FastNoTemp /\ RefusedNoRestore /\ FSMObeforeDemote

(* --- Vivacité --- *)
Terminates == <>Terminal
=============================================================================
