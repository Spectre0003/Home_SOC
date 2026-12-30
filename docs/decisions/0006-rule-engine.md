# 6. A small rule engine with two rule types

Date: 2026-12-30
Status: Accepted, implemented in Stage 4

## Context

ADR 0001 settled that Home SOC has its own rule format. This record covers what
that format can express, and how it is loaded and run.

Up to v1.3 each detection was Python, with its threshold in `config.yaml`. The
same idea, "enough matching events for one entity", was written out five times.

## Decision

**Two rule types.** `threshold` counts events, or different values of a field,
within a burst (ADR 0005). `sequence` finds events followed by another within a
set time. Those cover the six v1.3 detections and the five added in v1.4.

The roadmap also listed `absence` and `allowlist_violation`. They are not built,
because nothing needs them yet. A type with no rule using it cannot be tested
against anything real.

**One file per rule, and no code in it.** Conditions are equality, "one of" and
"not". The addition in v1.4 is a field, `source.scope`, not an operator: whether
an address is public is worked out once in Python, and rules compare the result.

**Strict loading.** A rule that never matches looks the same as a quiet network.
So unknown keys, fields and values are errors, and one invalid rule stops
detection completely. Every problem is reported at once.

**Validation in Python, not JSON Schema.** It avoids a dependency, checks things
a schema cannot (that a message only uses fields the rule groups by), and allows
messages that suggest the fix.

**Tuning is separate from the rule.** `rules.overrides` changes a rule's
threshold, timing, severity or whether it runs. It cannot change what the rule
matches; that is a different detection and needs its own file.

**Alerts copy the title and technique.** Rule files can be edited or deleted, and
an old alert must still say what it was about.

## Consequences

Adding a detection takes one file. Settings from a v1.3 `config.yaml` that had
been changed from the default are applied as overrides, with a message saying so.

Every run evaluates every rule over all retained events. Alerts are stored once,
so this is wasteful but not wrong, and it lets a new rule find past activity.
Stage 8's continuous ingestion will need to look only at recent events.

One attack can trigger several rules: a fast password spray is also a brute force
from one address. Each raises its own alert until Stage 7 groups them.
