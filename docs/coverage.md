# Detection coverage

Generated 2027-01-02. One row per ATT&CK technique the enabled rules cover,
with the replay scenario that exercises it. Regenerate with
`homesoc coverage --report docs/coverage.md`.

5 of 5 technique(s) have a passing scenario.

| Technique | Name | Rules | Scenario | Result |
|---|---|---|---|---|
| T1110 | Brute Force | correlated-failures-then-success, linux-failed-logins, windows-failed-logons | ssh_bruteforce | pass |
| T1110.001 | Brute Force: Password Guessing | linux-brute-force-source, linux-slow-brute-force, windows-failed-logons-account, windows-slow-brute-force | slow_bruteforce, ssh_bruteforce | pass |
| T1110.003 | Brute Force: Password Spraying | linux-password-spray, windows-password-spray | password_spray | pass |
| T1133 | External Remote Services | windows-rdp-public-source | windows_rdp | pass |
| T1548.003 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | linux-sudo-failure | sudo_failure | pass |

Live detection latency per technique comes from the lab validation runs described in the README, not from this report.
