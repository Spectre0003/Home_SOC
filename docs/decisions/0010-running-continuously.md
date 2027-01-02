# 10. Short runs on a timer, and knowing when they fail

Date: 2027-01-01
Status: Accepted, implemented in Stage 8

## Context

The pipeline ran when someone typed a command. To be monitoring, it has to run by
itself, for weeks, and say so when it stops working.

## Decision

**A systemd timer, not a daemon.** The whole pipeline runs every five minutes and ends.
A daemon could react within seconds, but it would need its own reconnecting, its own
recovery and its own scheduling. A run that fails is simply followed by the next one.
Five minutes is a fair delay for a lab.

**One timer, not one per stage.** The roadmap had separate timers for collecting and
detecting. The stages depend on each other, so they run in order in one process. A lock
keeps a run started by hand from overlapping.

**Logs are read on from a stored position.** Copying all of `auth.log` every time was
harmless a few times a day. Every five minutes, it would fill the disk. A rotated log is
recognised by a hash of its first bytes and read to its end first. Its inode would be
simpler, but inodes are reused. If the old log cannot be found, a warning says that lines
may be missing.

**The journal is no longer copied.** Nothing ever read the copies, and `journalctl`
shows the original.

**"Nothing new" and "could not look" are different results.** Collectors raise an error
if they could not find out. Each source has a health record, as does detection itself,
since one invalid rule stops all of them. After 30 minutes of failing, a notification is
sent once, and another when it works again.

**Detection still goes over every stored event.** Looking only at recent ones would
miss late data and make new rules blind to the past. Measured at 130,000 events, about
90 days of this lab, it takes 4 seconds.

**The service runs as an ordinary user.** systemd makes everything read-only for it
except the folders the pipeline writes to.

## Consequences

An attack is reported up to five minutes after it happens, plus the time of the run.

Each collection over WinRM is itself a logon on the endpoint, and is recorded there.

If the server is down, nothing is sent. Noticing that takes something outside of it.
