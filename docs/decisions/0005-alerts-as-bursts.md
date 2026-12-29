# 5. One alert per burst of activity

Date: 2026-12-29
Status: Accepted, implemented in Stage 3

## Context

Keying alerts on `(rule_id, entity_key, window_start)` requires a definition of
when a window starts. Up to v1.2 the threshold rules had no window at all: they
counted every failure in the retained logs. Five failures in four months met a
threshold of five, and once met it stayed met.

## Options

1. **Fixed clock windows** (every hour, on the hour). Simple and stable, but an
   attack that crosses the boundary is cut in two, and either half may fall below
   the threshold.
2. **A sliding window ending now.** No boundary problem, but the window's start
   moves on every run, so it cannot identify an alert.
3. **Bursts.** Consecutive events belong together while the pause between them is
   no longer than a set gap. The burst starts at its first event.

## Decision

Bursts, with a gap of 60 minutes (`detection.burst_gap_minutes`). A stored alert
is the same finding when rule and entity match and the time spans overlap; it is
then updated, not repeated. Updates only widen an alert, so pruning old events
cannot shrink it.

Correlation keeps its own shorter window. Successes for the same account and
source whose windows overlap are combined into one alert.

## Consequences

An attack in progress is one alert whose count and end time grow.

An attacker who tries less often than the gap allows never forms a burst and is
not detected. Raising the gap narrows that opening and merges more unrelated
activity. Catching slow attacks properly needs a rule of its own with a long
window, which Stage 4's rule format should allow for.

Quick reconnects after one set of failures now raise one alert, which resolves
the form of D14 seen on the real deployment. Combining alerts from different
rules into one incident is still Stage 7.
