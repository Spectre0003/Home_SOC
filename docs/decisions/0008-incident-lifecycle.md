# 8. Incidents as cases

Date: 2026-12-30
Status: Accepted, implemented in Stage 7

## Context

Up to v1.6 each alert had its own incident, always `open`. A password spray opened
three, and there was no way to say that one had been looked at.

## Decision

**One incident for each attack.** Alerts are grouped by source address, if they are no
more than an hour apart. An alert about a whole host names no source, so it goes with
the address most of its events came from. Without any address, alerts are grouped by
host. Two attackers at the same time stay apart.

Grouping by account was considered and rejected. A spray touches many accounts, and
two attackers trying `root` have nothing else in common.

**Incidents are never merged.** If a later alert connects two, it joins the more recent
one. A number someone has written down must keep meaning the same thing.

**Three statuses and three verdicts.** An incident is `open`, `investigating` or
`closed`. A closed one is `confirmed`, a `test`, or a `false_positive`. The roadmap had
`triaging`, `confirmed` and `contained` as separate statuses. One person in a lab would
not use them, and "confirmed" is a conclusion, not a step.

**Closing needs a reason,** and every change is recorded with who made it. Database
triggers refuse to change or delete the history.

**A closed incident reopens if the attack goes on.** It remembers the latest activity
it covered. Anything later was not part of what someone judged. Older activity, found
by a new rule, does not reopen it.

**A mute cannot reach back.** It covers activity from when it was made until it ends,
at most 30 days, going by the time in the logs. An alert that starts before or lasts
longer is not muted. A muted alert is still stored, scored and listed.

**Each rule names its response,** instead of one severity threshold for all. Which
action makes sense depends on what was found.

## Consequences

The upgrade rebuilds all incidents, with new numbers. Nothing a person wrote was lost,
since nothing could be written before.

A false positive no longer counts against its source, which closes the gap left by
ADR 0007. A test still does: it was a real attack, made on purpose.

A slow attack from many addresses becomes many incidents. An attacker who changes
address is a new source.

The history protects against mistakes, not against someone with access to the database
file. The name in it is whoever was logged in.
