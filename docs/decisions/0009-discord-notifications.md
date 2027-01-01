# 9. Notifications through a Discord webhook

Date: 2026-12-30
Status: Accepted, implemented in Stage 8

## Context

Until now, finding out about an attack meant running a command and reading its output.
Once the pipeline runs by itself, it has to speak up.

## Decision

**A Discord webhook.** It needs one address and no bot, mail server or extra library.

**Off unless configured.** This is the first part of the project that sends anything out
of the network. Incident titles, addresses, account names and host names go to Discord.
That is acceptable for a lab. For anything else, it would need another channel.

**One message per run.** An incident is worth telling about when it is new, when it
reopens because the attack went on, and when it becomes more severe. All of them go into
one message, so an attack cannot flood the channel.

**Risk decides, not severity.** `notify.min_risk` uses the score from ADR 0007, which
already takes the machine and the source into account.

**Recorded after delivery.** If sending fails, the next run tries again. A crash between
sending and recording means a second message, which is better than none.

**Attacker-chosen text is shown as code.** Someone can try to log in with a link or
`@everyone` as the account name. Mentions are also switched off for the whole message.

**The address is a secret.** It never appears in a log or an error, only Discord's own
hosts are accepted, and redirects are not followed.

## Consequences

Someone who gets hold of the address can post false alerts, though not read anything.
Deleting the webhook in Discord ends that.

If the network is down, no message arrives. Noticing that monitoring itself has stopped
is a separate matter.
