# Log samples

Written by hand to follow the exact format of real logs. The addresses, hosts and
accounts are invented; `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24` are
reserved for documentation.

| File | What it is for |
|---|---|
| `linux_normal.log` | An ordinary day: logins by key and password, sudo, cron, disconnects. Must raise nothing. |
| `linux_attacks.log` | A brute force that succeeds, a password spray, and a slow brute force. |
| `linux_syslog.log` | The older timestamp format, without a year. |
| `linux_repeated.log` | Failures that rsyslog shortened to `message repeated N times`. |
| `linux_hostile.log` | Account names made to look like log messages, addresses and times. |
| `windows_attacks.log` | Failed logons over SMB ending in a success, and a remote desktop logon from the internet. |
| `windows_damaged.log` | Cut-off, empty and unrelated records among good ones. |
| `expected.json` | The alerts and incidents the two attack files must produce together. |

If you add a sample from a real machine, replace its addresses, host names and
accounts first.
