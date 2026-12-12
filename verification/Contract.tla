---- MODULE Contract ----
\* sync: ccefd0e5c6e15e66f505ec2c833583d02eb152de
EXTENDS Naturals
CONSTANT Cases
\* anchor sample: verification/model.k:5@ccefd0e
\* anchor accepted: verification/model.k:5@ccefd0e
\* anchor post: verification/model.k:5@ccefd0e
VARIABLES sample, accepted, post
vars == <<sample, accepted, post>>
Expected == {1}
Observed == {1}
PostOK == {1,2,3,4,5,6,7,8}
Init == /\ sample = 0 /\ accepted = FALSE /\ post = TRUE
\* anchor Evaluate: verification/model.k:5@ccefd0e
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
