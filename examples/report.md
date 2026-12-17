# Authentication log review

**Client:** Demo Client  
**Host:** modal  
**Generated:** 2026-12-17T14:55:08+02:00  
**Tool:** Tito LogEye 1.0.0

## Summary

| Severity | Findings |
| --- | --- |
| Critical | 1 |
| High | 4 |
| Medium | 2 |
| Low | 0 |
| Info | 0 |

130 log lines from 2 file(s) were reviewed, covering 130 authentication events between 2026-12-10T03:00:00+02:00 and 2026-12-10T05:00:00+02:00.

| Metric | Count |
| --- | --- |
| Failed authentications | 85 |
| Successful logins | 6 |
| sudo failures | 1 |
| Rejected web login requests | 28 |
| Distinct source addresses | 16 |

## Findings

### 1. CRITICAL - Login to 'deploy' from 45.77.1.9 succeeded after 5 failures

5 failed logins for 'deploy' from 45.77.1.9 in the 30 minutes before a successful password login. Treat the account as possibly compromised until proven otherwise.

| Detail | Value |
| --- | --- |
| user | deploy |
| src_ip | 45.77.1.9 |
| failures_before | 5 |
| login_method | password |
| location | Singapore/Singapore |

Evidence:

| Time | Source | Line | Event |
| --- | --- | --- | --- |
| 2026-12-10T04:30:00+02:00 | auth.log | 81 | `Dec 10 04:30:00 web01 sshd[1700]: Failed password for deploy from 45.77.1.9 port 48000 ssh2` |
| 2026-12-10T04:30:30+02:00 | auth.log | 82 | `Dec 10 04:30:30 web01 sshd[1700]: Failed password for deploy from 45.77.1.9 port 48001 ssh2` |
| 2026-12-10T04:31:00+02:00 | auth.log | 83 | `Dec 10 04:31:00 web01 sshd[1700]: Failed password for deploy from 45.77.1.9 port 48002 ssh2` |
| 2026-12-10T04:31:30+02:00 | auth.log | 84 | `Dec 10 04:31:30 web01 sshd[1700]: Failed password for deploy from 45.77.1.9 port 48003 ssh2` |
| 2026-12-10T04:32:00+02:00 | auth.log | 85 | `Dec 10 04:32:00 web01 sshd[1700]: Failed password for deploy from 45.77.1.9 port 48004 ssh2` |
| 2026-12-10T04:33:00+02:00 | auth.log | 86 | `Dec 10 04:33:00 web01 sshd[1710]: Accepted password for deploy from 45.77.1.9 port 48100 ssh2` |

**Recommended fix:** Reset the account's credentials, review what it did after the login, check for added keys or cron jobs, and require MFA.

### 2. HIGH - Account admin attacked from 8 addresses

8 failed logins for 'admin' came from 8 distinct addresses within 60 minutes, which points to a distributed attack on one account.

| Detail | Value |
| --- | --- |
| user | admin |
| addresses | 45.70.10.9, 45.71.11.9, 45.72.12.9, 45.73.13.9, 45.74.14.9, 45.75.15.9, 45.76.16.9, 45.77.17.9 |
| failures | 8 |

Evidence:

| Time | Source | Line | Event |
| --- | --- | --- | --- |
| 2026-12-10T03:50:00+02:00 | auth.log | 50 | `Dec 10 03:50:00 web01 sshd[1500]: Failed password for admin from 45.70.10.9 port 46000 ssh2` |
| 2026-12-10T03:50:20+02:00 | auth.log | 51 | `Dec 10 03:50:20 web01 sshd[1500]: Failed password for admin from 45.71.11.9 port 46001 ssh2` |
| 2026-12-10T03:50:40+02:00 | auth.log | 52 | `Dec 10 03:50:40 web01 sshd[1500]: Failed password for admin from 45.72.12.9 port 46002 ssh2` |
| 2026-12-10T03:51:00+02:00 | auth.log | 53 | `Dec 10 03:51:00 web01 sshd[1500]: Failed password for admin from 45.73.13.9 port 46003 ssh2` |
| 2026-12-10T03:51:20+02:00 | auth.log | 54 | `Dec 10 03:51:20 web01 sshd[1500]: Failed password for admin from 45.74.14.9 port 46004 ssh2` |
| 2026-12-10T03:51:40+02:00 | auth.log | 55 | `Dec 10 03:51:40 web01 sshd[1500]: Failed password for admin from 45.75.15.9 port 46005 ssh2` |

**Recommended fix:** Check the account's password strength and MFA state, block the source ranges, and consider a temporary AllowUsers restriction.

### 3. HIGH - Password spray from 192.0.2.77

192.0.2.77 tried 10 different usernames with few attempts each inside 60 minutes: the pattern of a spray attack rather than a single-account brute force.

| Detail | Value |
| --- | --- |
| src_ip | 192.0.2.77 |
| usernames | test0, test1, test2, test3, test4, test5, test6, test7, test8, test9 |
| window_seconds | 3600 |
| location | United-States/Ashburn |

Evidence:

| Time | Source | Line | Event |
| --- | --- | --- | --- |
| 2026-12-10T04:10:00+02:00 | auth.log | 59 | `Dec 10 04:10:00 web01 sshd[1600]: Failed password for invalid user test0 from 192.0.2.77 port 47000 ssh2` |
| 2026-12-10T04:10:06+02:00 | auth.log | 60 | `Dec 10 04:10:06 web01 sshd[1600]: Failed password for invalid user test1 from 192.0.2.77 port 47001 ssh2` |
| 2026-12-10T04:10:12+02:00 | auth.log | 61 | `Dec 10 04:10:12 web01 sshd[1600]: Failed password for invalid user test2 from 192.0.2.77 port 47002 ssh2` |
| 2026-12-10T04:10:18+02:00 | auth.log | 62 | `Dec 10 04:10:18 web01 sshd[1600]: Failed password for invalid user test3 from 192.0.2.77 port 47003 ssh2` |
| 2026-12-10T04:10:24+02:00 | auth.log | 63 | `Dec 10 04:10:24 web01 sshd[1600]: Failed password for invalid user test4 from 192.0.2.77 port 47004 ssh2` |
| 2026-12-10T04:10:30+02:00 | auth.log | 64 | `Dec 10 04:10:30 web01 sshd[1600]: Failed password for invalid user test5 from 192.0.2.77 port 47005 ssh2` |

**Recommended fix:** Block the source, enable fail2ban or sshguard with a per-source rule, and review the targeted accounts for weak passwords.

### 4. HIGH - Password spray from 198.51.100.23

198.51.100.23 tried 10 different usernames with few attempts each inside 60 minutes: the pattern of a spray attack rather than a single-account brute force.

| Detail | Value |
| --- | --- |
| src_ip | 198.51.100.23 |
| usernames | ahmed, hala, hassan, karim, mona, nour, omar, salma, sara, youssef |
| window_seconds | 3600 |
| location | Germany/Frankfurt |

Evidence:

| Time | Source | Line | Event |
| --- | --- | --- | --- |
| 2026-12-10T03:40:00+02:00 | auth.log | 38 | `Dec 10 03:40:00 web01 sshd[1400]: Failed password for ahmed from 198.51.100.23 port 45000 ssh2` |
| 2026-12-10T03:40:12+02:00 | auth.log | 39 | `Dec 10 03:40:12 web01 sshd[1400]: Failed password for mona from 198.51.100.23 port 45001 ssh2` |
| 2026-12-10T03:40:24+02:00 | auth.log | 40 | `Dec 10 03:40:24 web01 sshd[1400]: Failed password for sara from 198.51.100.23 port 45002 ssh2` |
| 2026-12-10T03:40:36+02:00 | auth.log | 41 | `Dec 10 03:40:36 web01 sshd[1400]: Failed password for omar from 198.51.100.23 port 45003 ssh2` |
| 2026-12-10T03:40:48+02:00 | auth.log | 42 | `Dec 10 03:40:48 web01 sshd[1400]: Failed password for hassan from 198.51.100.23 port 45004 ssh2` |
| 2026-12-10T03:41:00+02:00 | auth.log | 43 | `Dec 10 03:41:00 web01 sshd[1400]: Failed password for nour from 198.51.100.23 port 45005 ssh2` |

**Recommended fix:** Block the source, enable fail2ban or sshguard with a per-source rule, and review the targeted accounts for weak passwords.

### 5. HIGH - Password guessing from 203.0.113.45

35 failed authentications from 203.0.113.45, 35 of them inside a 10 minute window. 1 username(s) targeted.

| Detail | Value |
| --- | --- |
| src_ip | 203.0.113.45 |
| failures | 35 |
| peak_in_window | 35 |
| window_seconds | 600 |
| window_start | 2026-12-10T03:20:00+02:00 |
| window_end | 2026-12-10T03:26:00+02:00 |
| usernames | root |
| location | Netherlands/Amsterdam |

Evidence:

| Time | Source | Line | Event |
| --- | --- | --- | --- |
| 2026-12-10T03:20:00+02:00 | auth.log | 3 | `Dec 10 03:20:00 web01 sshd[1200]: Failed password for root from 203.0.113.45 port 40000 ssh2` |
| 2026-12-10T03:20:09+02:00 | auth.log | 4 | `Dec 10 03:20:09 web01 sshd[1200]: Failed password for root from 203.0.113.45 port 40001 ssh2` |
| 2026-12-10T03:20:18+02:00 | auth.log | 5 | `Dec 10 03:20:18 web01 sshd[1200]: Failed password for root from 203.0.113.45 port 40002 ssh2` |
| 2026-12-10T03:20:27+02:00 | auth.log | 6 | `Dec 10 03:20:27 web01 sshd[1200]: Failed password for root from 203.0.113.45 port 40003 ssh2` |
| 2026-12-10T03:20:36+02:00 | auth.log | 7 | `Dec 10 03:20:36 web01 sshd[1200]: Failed password for root from 203.0.113.45 port 40004 ssh2` |
| 2026-12-10T03:20:45+02:00 | auth.log | 8 | `Dec 10 03:20:45 web01 sshd[1200]: Failed password for root from 203.0.113.45 port 40005 ssh2` |

**Recommended fix:** Block the source at the firewall, rate-limit sshd (MaxStartups, fail2ban or sshguard), and disable password authentication in favour of keys.

### 6. MEDIUM - Username enumeration from 192.0.2.77

192.0.2.77 tried 15 usernames that do not exist on this host within 60 minutes.

| Detail | Value |
| --- | --- |
| src_ip | 192.0.2.77 |
| usernames | test0, test1, test10, test11, test12, test13, test14, test2, test3, test4, test5, test6, test7, test8, test9 |
| location | United-States/Ashburn |

Evidence:

| Time | Source | Line | Event |
| --- | --- | --- | --- |
| 2026-12-10T04:10:00+02:00 | auth.log | 59 | `Dec 10 04:10:00 web01 sshd[1600]: Failed password for invalid user test0 from 192.0.2.77 port 47000 ssh2` |
| 2026-12-10T04:10:06+02:00 | auth.log | 60 | `Dec 10 04:10:06 web01 sshd[1600]: Failed password for invalid user test1 from 192.0.2.77 port 47001 ssh2` |
| 2026-12-10T04:10:12+02:00 | auth.log | 61 | `Dec 10 04:10:12 web01 sshd[1600]: Failed password for invalid user test2 from 192.0.2.77 port 47002 ssh2` |
| 2026-12-10T04:10:18+02:00 | auth.log | 62 | `Dec 10 04:10:18 web01 sshd[1600]: Failed password for invalid user test3 from 192.0.2.77 port 47003 ssh2` |
| 2026-12-10T04:10:24+02:00 | auth.log | 63 | `Dec 10 04:10:24 web01 sshd[1600]: Failed password for invalid user test4 from 192.0.2.77 port 47004 ssh2` |
| 2026-12-10T04:10:30+02:00 | auth.log | 64 | `Dec 10 04:10:30 web01 sshd[1600]: Failed password for invalid user test5 from 192.0.2.77 port 47005 ssh2` |

**Recommended fix:** Block the source and consider fail2ban with a low retry count; nonexistent usernames should not be confirmed by the login prompt.

### 7. MEDIUM - Web login brute force from 198.51.100.23

28 rejected requests (401/403) to login pages from 198.51.100.23, 28 of them inside 10 minutes.

| Detail | Value |
| --- | --- |
| src_ip | 198.51.100.23 |
| rejected | 28 |
| peak_in_window | 28 |
| paths | /wp-login.php |
| location | Germany/Frankfurt |

Evidence:

| Time | Source | Line | Event |
| --- | --- | --- | --- |
| 2026-12-10T04:00:00+02:00 | access.log | 1 | `198.51.100.23 - - [10/Dec/2026:04:00:00 +0200] "POST /wp-login.php HTTP/1.1" 401 512 "-" "python-requests/2.31"` |
| 2026-12-10T04:00:07+02:00 | access.log | 2 | `198.51.100.23 - - [10/Dec/2026:04:00:07 +0200] "POST /wp-login.php HTTP/1.1" 401 512 "-" "python-requests/2.31"` |
| 2026-12-10T04:00:14+02:00 | access.log | 3 | `198.51.100.23 - - [10/Dec/2026:04:00:14 +0200] "POST /wp-login.php HTTP/1.1" 401 512 "-" "python-requests/2.31"` |
| 2026-12-10T04:00:21+02:00 | access.log | 4 | `198.51.100.23 - - [10/Dec/2026:04:00:21 +0200] "POST /wp-login.php HTTP/1.1" 401 512 "-" "python-requests/2.31"` |
| 2026-12-10T04:00:28+02:00 | access.log | 5 | `198.51.100.23 - - [10/Dec/2026:04:00:28 +0200] "POST /wp-login.php HTTP/1.1" 401 512 "-" "python-requests/2.31"` |
| 2026-12-10T04:00:35+02:00 | access.log | 6 | `198.51.100.23 - - [10/Dec/2026:04:00:35 +0200] "POST /wp-login.php HTTP/1.1" 401 512 "-" "python-requests/2.31"` |

**Recommended fix:** Rate-limit the login endpoint at the web server or WAF, add a captcha or lockout, and block the source if the traffic is not legitimate.

## Top source addresses

| Address | Failures | Logins | Usernames tried |
| --- | --- | --- | --- |
| 203.0.113.45 | 35 | 0 | root |
| 192.0.2.77 | 22 | 0 | test0, test1, test10, test11, test12 |
| 198.51.100.23 | 12 | 0 | ahmed, dina, hala, hassan, karim |
| 45.77.1.9 | 5 | 2 | deploy |
| 45.70.10.9 | 1 | 0 | admin |
| 45.71.11.9 | 1 | 0 | admin |
| 45.72.12.9 | 1 | 0 | admin |
| 45.73.13.9 | 1 | 0 | admin |
| 45.74.14.9 | 1 | 0 | admin |
| 45.75.15.9 | 1 | 0 | admin |

## What was reviewed

| File | Lines | Parsed events | SHA-256 |
| --- | --- | --- | --- |
| examples/auth.log | 91 | 91 | `0cc9a755a7da2beb2fdcb1be77607dd7` |
| examples/access.log | 39 | 39 | `0755b3ee505608b0e2a9e111a68e738a` |

## Method and limits

- Logs were read only. Nothing on the host was modified and no network request was made.
- Detection thresholds: 10 failures in 10 minutes from one address, 10 usernames sprayed in 60 minutes, 8 addresses against one account, 20 rejected web login requests in 10 minutes.
- Geolocation is not built in. Location findings depend on the CIDR-to-label file supplied for this review.
- A missing finding means the reviewed files did not show that behaviour, not that it never happened. Logs rotate: cover the full retention window for a complete picture.

