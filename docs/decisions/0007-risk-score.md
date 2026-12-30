# 7. An additive, explained risk score

Date: 2026-12-30
Status: Accepted, implemented in Stage 6

## Context

A severity belongs to a rule, so every alert from that rule has the same one. It
cannot say that a brute force against the SOC server matters more than one against a
test machine, or that the source has attacked before.

The roadmap proposed multiplying factors: severity × asset × identity × novelty ×
intelligence.

## Decision

**A sum, not a product.** Each severity has a starting value, and each fact adds or
takes away a fixed number of points. The result is limited to 0–100. With a product,
the effect of one fact depends on all the others, and there is no simple answer to
"why is this 75?". With a sum, the answer is a short list, stored with the alert and
shown wherever the score is.

**It changes the order, never what is shown.** The facts can mislead, so no score is
low enough to hide an alert or stop an incident being opened. Response actions still
depend on severity.

**Offline only.** The context is what the user describes in `config.yaml`, and what
the stored events show. Country and reputation lookups were considered and left out:
nearly every address in a home lab is private, and a lookup would send the others to
a third party.

**History is worked out once.** Whether a source was new or usual is stored when the
alert is raised, because retention later deletes the events that show it. Everything
else is recalculated on each run, so describing a machine updates old alerts too.

## Trust must not be earned by breaking in

The first version took 15 points off for a source with successful logins on three or
more earlier days. On the real deployment, that lowered the score of a password spray
from Kali: it had regular logins, but was also the source of two CRITICAL alerts for
failed logins followed by a success.

So a source behind an earlier HIGH or CRITICAL alert is never treated as usual, and
adds 10 points instead. The two alerts must be at least an hour apart, because one
attack raises several.

## Consequences

The points are a judgement, not a measurement. They are constants in one file,
`homesoc/enrich/scoring.py`.

Someone who mistypes their own password often enough to raise a HIGH alert becomes a
source of an earlier attack, and stays one. Stage 7 lets an incident be closed as a
false positive, and such alerts should then stop counting.
