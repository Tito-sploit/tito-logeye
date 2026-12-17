# Tito LogEye

Read-only authentication log triage for Linux servers. Point it at your sshd, sudo and web access logs and it tells you, in plain language, whether someone tried to guess their way in, whether an account was broken into, and whether anyone logged in from a place you do not expect.

It writes a report you can hand to a client: a short terminal summary, a Markdown document, and a JSON file for anything downstream.

```
$ python3 logeye.py /var/log/auth.log --geo-csv geo.csv --expected-label Egypt \
      --markdown review.md --json review.json

Tito LogEye 1.0.0
Host: web01   Generated: 2026-12-10T09:12:44+02:00
Reviewed: 1 file(s), 48213 lines, 1904 events
Log time range: 2026-12-03T00:00:01+02:00 -> 2026-12-10T08:59:12+02:00

Failed authentications: 1762   Successful logins: 41   sudo failures: 3   web rejections: 98
Distinct source addresses: 63

Findings: CRITICAL=1  HIGH=4  MEDIUM=2

[1] CRITICAL  Login to 'deploy' from 45.77.1.9 succeeded after 5 failures
    5 failed logins for 'deploy' from 45.77.1.9 in the 30 minutes before a successful password login.
    Treat the account as possibly compromised until proven otherwise.
    fix: Reset the account's credentials, review what it did after the login, check for added keys or cron
         jobs, and require MFA.
```

## What it detects

| Rule | What it means | Default trigger |
| --- | --- | --- |
| `ssh-brute-force` | One address hammering the host | 10 failures in 10 minutes |
| `password-spray` | One address, many usernames, few tries each | 10 usernames in 60 minutes |
| `distributed-account-attack` | Many addresses, one account | 8 addresses in 60 minutes |
| `username-enumeration` | Probing for accounts that do not exist | 15 invalid usernames in 60 minutes |
| `success-after-failures` | A login that worked right after failures for the same user | 3 failures in the previous 30 minutes |
| `login-from-attacking-address` | A login from an address that was attacking other accounts | any |
| `first-seen-source` | A login from an address not in your baseline | needs `--baseline` |
| `unexpected-location` | A login from a country outside your expected list | needs `--geo-csv` and `--expected-label` |
| `impossible-travel` | The same account used from two distant places in a short time | needs `--geo-csv` |
| `root-login` | Direct root login over SSH | any |
| `web-login-brute-force` | Rejected requests to login pages | 20 rejections in 10 minutes |

Severity rises with volume: a brute force three times over the threshold is reported as high, ten times over as critical. Where two rules describe the same source, the stronger one is kept and the weaker one is dropped, so a spray is not also listed as a plain brute force.

## Install

Nothing to install. One file, Python 3.8 or newer, standard library only.

```bash
git clone https://github.com/Tito-sploit/tito-logeye.git
cd tito-logeye
python3 logeye.py --help
```

## Use

```bash
# default logs on a Debian/Ubuntu host
sudo python3 logeye.py

# explicit files, with a client-ready report
python3 logeye.py /var/log/auth.log /var/log/auth.log.1 \
    --client "Acme Ltd" --markdown review.md --json review.json

# logs piped in, e.g. from another host or from journald
journalctl -u ssh --since "-7 days" | python3 logeye.py --tz Africa/Cairo

# only last week, only high and above as a CI gate
python3 logeye.py /var/log/secure --since 2026-12-03 --fail-on high
```

Reading `/var/log/auth.log` and `/var/log/secure` usually needs root. The tool never writes to the logs, so read-only access is enough; `sudo cat` piped into stdin works just as well.

### Logins from unusual places

There is no GeoIP database inside the tool and it makes no network lookups. You supply the mapping, which keeps the review private and predictable:

```csv
# geo.csv
cidr,label
197.32.0.0/16,Egypt/Cairo
10.0.0.0/8,Office-LAN
45.0.0.0/8,Singapore/Singapore
```

```bash
python3 logeye.py /var/log/auth.log --geo-csv geo.csv --expected-label Egypt --expected-label Office-LAN
```

Any login from a country not listed in `--expected-label` is reported, and so is the same account appearing in two countries within `--travel-window` minutes. Private and loopback addresses are never treated as unexpected locations.

### Learning what normal looks like

Run it once on a quiet period and keep the baseline:

```bash
python3 logeye.py /var/log/auth.log --save-baseline baseline.json
```

Later runs compare against it and flag logins from addresses never seen before:

```bash
python3 logeye.py /var/log/auth.log --baseline baseline.json
```

The baseline is a plain JSON list of addresses with the host and generation time, so it can live in git and be reviewed.

## Options that matter

| Option | Purpose |
| --- | --- |
| `--since`, `--until` | Limit the window (`YYYY-MM-DD` or `YYYY-MM-DD HH:MM`) |
| `--tz` | Timezone for logs that carry none, e.g. `Africa/Cairo` |
| `--year` | Year for syslog lines, which omit it (rolls over Dec to Jan) |
| `--window`, `--brute-threshold` | Tune the brute force rule |
| `--spray-users`, `--spray-window` | Tune spray and distributed rules |
| `--web-threshold`, `--web-login-path` | Tune web login detection |
| `--no-web` | Skip access log parsing |
| `--json`, `--markdown` | Write machine-readable and client-ready reports |
| `--fail-on` | Exit status 2 when a finding at that severity exists, for cron or CI |

## What the reports contain

The Markdown report has the severity summary, every finding with its evidence lines quoted from the log, the recommended fix, the list of addresses with the most failures, a table of every file reviewed with its SHA-256, and the detection thresholds used. The hash table matters when the report leaves your hands: it shows the exact log files the findings came from.

## Limits you should know

- **Log rotation.** It reads the files you give it. To cover a full retention window, pass the rotated files too (`auth.log`, `auth.log.1`, `auth.log.2.gz` after decompressing).
- **Syslog has no year.** The year comes from `--year` and rolls over when the month goes backwards. A log spanning more than one year boundary needs the files split per year.
- **Duplicated lines are not double counted**, but a `pam_unix(sshd:auth)` failure is not counted separately from the matching `Failed password` line. If your host logs only PAM failures and not sshd messages, count on `maximum authentication attempts exceeded` lines instead.
- **No GeoIP.** Location findings exist only when you supply a CIDR file.
- **A quiet report is not proof of safety.** It means the reviewed files did not show these patterns in the period covered.

## Read-only by design

`logeye.py` opens log files for reading, writes only the report paths you ask for, and makes no network requests. There is no code path that changes a file on the host.

## Authorised use only

Run this against systems and logs you own or have written permission to review. Reviewing someone else's logs without permission is not a security test, it is an intrusion.

## License

MIT. See [LICENSE](LICENSE).
