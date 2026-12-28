---- MODULE HttpEvidenceSink ----
EXTENDS Integers

VARIABLES phase, decorations, sends
vars == <<phase, decorations, sends>>
States == {"Ready", "Decorated", "Sending", "Failed", "Complete"}

Init == phase = "Ready" /\ decorations = 0 /\ sends = 0

DecorateSuccess ==
    phase = "Ready" /\ decorations = 0 /\
    phase' = "Decorated" /\ decorations' = 1 /\ sends' = sends

DecorateFailure ==
    phase = "Ready" /\ decorations = 0 /\
    phase' = "Failed" /\ decorations' = 1 /\ sends' = sends

Send ==
    phase = "Decorated" /\ sends = 0 /\
    phase' = "Sending" /\ decorations' = decorations /\ sends' = 1

Complete ==
    phase = "Sending" /\
    phase' = "Complete" /\ UNCHANGED <<decorations, sends>>

Reset ==
    phase \in {"Failed", "Complete"} /\
    phase' = "Ready" /\ decorations' = 0 /\ sends' = 0

Next == DecorateSuccess \/ DecorateFailure \/ Send \/ Complete \/ Reset
Spec == Init /\ [][Next]_vars

TypeInvariant == phase \in States /\ decorations \in 0..1 /\ sends \in 0..1
DecorationCountBound == decorations <= 1
SendCountBound == sends <= 1
NoSendAfterFailure == phase = "Failed" => sends = 0
OneSendPerDecoration == sends <= decorations
====
