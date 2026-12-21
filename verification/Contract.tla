---- MODULE Contract ----
\* sync: 6a5c1db19bd5ec46588f569cd88b9110a879a045
EXTENDS Naturals
CONSTANT Cases
\* anchor sample: verification/model.k:5@6a5c1db
\* anchor accepted: verification/model.k:5@6a5c1db
\* anchor post: verification/model.k:5@6a5c1db
VARIABLES sample, accepted, post
vars == <<sample, accepted, post>>
Expected == {1}
Observed == {1}
PostOK == {1,2,3,4,5,6,7,8}
Init == /\ sample = 0 /\ accepted = FALSE /\ post = TRUE
\* anchor Evaluate: verification/model.k:5@6a5c1db
Evaluate == /\ sample = 0
            /\ \E i \in 1..Cases :
                /\ sample' = i
                /\ accepted' = (i \in Observed)
                /\ post' = (i \in PostOK)
\* anchor Done: model-only — terminal observation
Done == /\ sample > 0
        /\ UNCHANGED vars
Next == Evaluate \/ Done
ContractHolds == (sample = 0) \/ ((accepted = (sample \in Expected)) /\ post)
====
