#!/usr/bin/env python3
"""
Tito LogEye - read-only authentication log triage for Linux servers.

Reads sshd / sudo / su logs and web access logs, then reports:
  * password-guessing campaigns (brute force, password spray, distributed attacks)
  * a successful login that follows failures (possible compromise)
  * logins from addresses never seen before (first-seen sources)
  * logins from unexpected countries/ASNs, if you supply a CIDR -> label CSV
  * web login brute force and username enumeration

Design rules:
  * Read-only. Files are opened for reading and nothing else is touched.
  * No network access. No bundled GeoIP database and no external lookups;
    use --geo-csv with your own CIDR -> label mapping.
  * Python 3.8+ standard library only.

Use it only on systems you are authorised to review.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Sequence, Tuple

VERSION = "1.0.0"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}

FAIL_ACTIONS = {"fail", "sudo_fail", "su_fail", "denied"}
SUCCESS_ACTIONS = {"success", "sudo_ok"}

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

SYSLOG_RE = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s"
)
ISO_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s"
)


# --------------------------------------------------------------------------
# Time handling
# --------------------------------------------------------------------------

class TimeResolver:
    """Resolve the timestamp at the start of a log line.

    Syslog timestamps carry no year, so the year is inferred and rolled over
    when the month goes backwards (Dec -> Jan).
    """

    def __init__(self, year: int, tz: timezone):
        self.year = year
        self.tz = tz
        self._last_month: Optional[int] = None

    def _iso(self, raw: str) -> Optional[datetime]:
        text = raw.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        text = text.replace(" ", "T", 1)
        if re.search(r"[+-]\d{2}$", text):
            text = text + ":00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=self.tz)
        return dt.astimezone(self.tz)

    def _syslog(self, match: "re.Match[str]") -> Optional[datetime]:
        mon = MONTHS.get(match.group(1))
        if mon is None:
            return None
        if self._last_month is not None and mon < self._last_month:
            self.year += 1
        self._last_month = mon
        try:
            dt = datetime(
                self.year,
                mon,
                int(match.group(2)),
                int(match.group(3)),
                int(match.group(4)),
                int(match.group(5)),
                tzinfo=self.tz,
            )
        except ValueError:
            return None
        return dt

    def from_line(self, line: str) -> Optional[datetime]:
        match = ISO_RE.match(line)
        if match:
            return self._iso(match.group(1))
        match = SYSLOG_RE.match(line)
        if match:
            return self._syslog(match)
        return None


def parse_when(text: str, tz: timezone) -> datetime:
    """Parse a --since/--until value into an aware datetime."""
    text = text.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(text, fmt)
        except ValueError:
            continue
        return dt.replace(tzinfo=tz)
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise SystemExit("logeye: cannot parse time %r (use YYYY-MM-DD or YYYY-MM-DD HH:MM)" % text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=tz)
    return dt.astimezone(tz)


# --------------------------------------------------------------------------
# Events and parsing
# --------------------------------------------------------------------------

@dataclass
class Event:
    ts: datetime
    service: str
    action: str
    user: Optional[str]
    src_ip: Optional[str]
    source: str
    line_no: int
    raw: str
    path: Optional[str] = None
    status: Optional[int] = None
    method: Optional[str] = None
    detail: str = ""


@dataclass
class FileInfo:
    path: str
    label: str
    lines: int = 0
    parsed: int = 0
    sha256: str = ""
    error: str = ""


SSHD_FAILED = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive/pam) for (invalid user )?(\S+) from (\S+) port \d+"
)
SSHD_ACCEPTED = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port (\d+)")
SSHD_MAXATT = re.compile(
    r"maximum authentication attempts exceeded for (?:invalid user )?(\S+) from (\S+)"
)
SUDO_OK = re.compile(
    r"sudo:\s+(\S+) : TTY=\S+ ; PWD=\S+ ; USER=(\S+) ; COMMAND=(.*)"
)
SUDO_BAD_PASS = re.compile(r"sudo:\s+(\S+) : (\d+) incorrect password attempts?")
SUDO_DENIED = re.compile(r"sudo:\s+(\S+) : user NOT in sudoers")
SUDO_COMMAND_DENIED = re.compile(r"sudo:\s+(\S+) : command not allowed")
SU_FAILED = re.compile(r"su: FAILED SU \(to (\S+)\) (\S+) on (\S+)")
SU_OK = re.compile(r"su: pam_unix\(su:session\): session opened for user (\S+) by (\S+)")

SSHD_HEADER = re.compile(r"sshd\[(\d+)\]:\s*(.*)$")
SUDO_HEADER = re.compile(r"sudo:\s+(.*)$")
SU_HEADER = re.compile(r"su(?:\[\d+\])?:\s+(.*)$")

WEB_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) '
)


def parse_ssh(ts: datetime, message: str, source: str, line_no: int, raw: str) -> Optional[Event]:
    match = SSHD_FAILED.search(message)
    if match:
        return Event(
            ts=ts,
            service="ssh",
            action="fail",
            user=match.group(2),
            src_ip=match.group(3),
            source=source,
            line_no=line_no,
            raw=raw,
            detail="invalid user" if match.group(1) else "",
        )
    match = SSHD_ACCEPTED.search(message)
    if match:
        return Event(
            ts=ts,
            service="ssh",
            action="success",
            user=match.group(2),
            src_ip=match.group(3),
            source=source,
            line_no=line_no,
            raw=raw,
            detail=match.group(1),
        )
    match = SSHD_MAXATT.search(message)
    if match:
        return Event(
            ts=ts,
            service="ssh",
            action="fail",
            user=match.group(1),
            src_ip=match.group(2),
            source=source,
            line_no=line_no,
            raw=raw,
            detail="max auth attempts",
        )
    return None


def parse_sudo(ts: datetime, message: str, source: str, line_no: int, raw: str) -> Optional[Event]:
    match = SUDO_OK.search(message)
    if match:
        return Event(
            ts=ts, service="sudo", action="sudo_ok", user=match.group(1), src_ip=None,
            source=source, line_no=line_no, raw=raw, detail=match.group(3).strip(),
        )
    match = SUDO_BAD_PASS.search(message)
    if match:
        return Event(
            ts=ts, service="sudo", action="sudo_fail", user=match.group(1), src_ip=None,
            source=source, line_no=line_no, raw=raw, detail="%s wrong password attempts" % match.group(2),
        )
    if SUDO_DENIED.search(message) or SUDO_COMMAND_DENIED.search(message):
        user = message.split(":", 1)[0].strip()
        return Event(
            ts=ts, service="sudo", action="denied", user=user, src_ip=None,
            source=source, line_no=line_no, raw=raw, detail=message.strip(),
        )
    return None


def parse_su(ts: datetime, message: str, source: str, line_no: int, raw: str) -> Optional[Event]:
    match = SU_FAILED.search(message)
    if match:
        return Event(
            ts=ts, service="su", action="su_fail", user=match.group(2), src_ip=None,
            source=source, line_no=line_no, raw=raw, detail="target=%s" % match.group(1),
        )
    match = SU_OK.search(message)
    if match:
        return Event(
            ts=ts, service="su", action="success", user=match.group(2), src_ip=None,
            source=source, line_no=line_no, raw=raw, detail="su to %s" % match.group(1),
        )
    return None


def parse_web(ts: datetime, line: str, source: str, line_no: int) -> Optional[Event]:
    match = WEB_LINE.match(line)
    if not match:
        return None
    try:
        stamp = datetime.strptime(match.group("ts"), "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    status = int(match.group("status"))
    return Event(
        ts=stamp,
        service="web",
        action="web_auth_fail" if status in (401, 403) else "web_request",
        user=None,
        src_ip=match.group("ip"),
        source=source,
        line_no=line_no,
        raw=line.rstrip("\n"),
        path=match.group("path"),
        status=status,
        method=match.group("method"),
    )


def parse_line(
    line: str,
    resolver: TimeResolver,
    source: str,
    line_no: int,
    login_path_re: "re.Pattern[str]",
    want_web: bool,
) -> Optional[Event]:
    if want_web and WEB_LINE.match(line):
        return parse_web(resolver.from_line(line) or datetime.now(resolver.tz), line, source, line_no)
    ts = resolver.from_line(line)
    if ts is None:
        return None
    match = SSHD_HEADER.search(line)
    if match:
        return parse_ssh(ts, match.group(2), source, line_no, line.rstrip("\n"))
    match = SUDO_HEADER.search(line)
    if match:
        return parse_sudo(ts, "sudo: " + match.group(1), source, line_no, line.rstrip("\n"))
    match = SU_HEADER.search(line)
    if match:
        return parse_su(ts, "su: " + match.group(1), source, line_no, line.rstrip("\n"))
    return None


def looks_like_web_log(first_line: str) -> bool:
    return bool(WEB_LINE.match(first_line))


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------

@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    summary: str
    recommendation: str
    evidence: List[Dict[str, object]] = field(default_factory=list)
    details: Dict[str, object] = field(default_factory=dict)


@dataclass
class Config:
    window: int = 600
    brute_threshold: int = 10
    spray_users: int = 10
    spray_window: int = 3600
    distributed_ips: int = 8
    success_window: int = 1800
    web_threshold: int = 20
    enum_users: int = 15
    travel_window: int = 60
    max_evidence: int = 6
    web_login_path: str = r"(?i)(login|signin|sign-in|log-in|wp-login|admin|auth|session|logon|xmlrpc|account)"


def sliding_window(times: Sequence[datetime], window: timedelta) -> Tuple[int, Optional[Tuple[datetime, datetime]]]:
    """Largest number of timestamps inside any window of the given length."""
    best = 0
    span: Optional[Tuple[datetime, datetime]] = None
    start = 0
    for end, moment in enumerate(times):
        while times[start] < moment - window:
            start += 1
        count = end - start + 1
        if count > best:
            best = count
            span = (times[start], moment)
    return best, span


def ev(event: Event) -> Dict[str, object]:
    return {
        "source": event.source,
        "line": event.line_no,
        "time": event.ts.isoformat(),
        "text": event.raw.strip()[:400],
    }


def escal(base: str, multiplier: int) -> str:
    if multiplier >= 10:
        return "critical"
    if multiplier >= 3:
        return "high"
    return base


def detect_brute_force(events: List[Event], cfg: Config) -> List[Finding]:
    groups: Dict[str, List[Event]] = {}
    for event in events:
        if event.action == "fail" and event.src_ip:
            groups.setdefault(event.src_ip, []).append(event)
    findings: List[Finding] = []
    for ip, items in groups.items():
        items.sort(key=lambda e: e.ts)
        count, span = sliding_window([e.ts for e in items], timedelta(seconds=cfg.window))
        if count < cfg.brute_threshold:
            continue
        users = sorted({e.user for e in items if e.user})
        multiplier = max(1, count // max(1, cfg.brute_threshold))
        findings.append(
            Finding(
                rule="ssh-brute-force",
                title="Password guessing from %s" % ip,
                severity=escal("medium", multiplier),
                summary="%d failed authentications from %s, %d of them inside a %d minute window. %d username(s) targeted."
                % (len(items), ip, count, cfg.window // 60, len(users)),
                recommendation="Block the source at the firewall, rate-limit sshd (MaxStartups, fail2ban or sshguard), "
                "and disable password authentication in favour of keys.",
                evidence=[ev(e) for e in items[: cfg.max_evidence]],
                details={
                    "src_ip": ip,
                    "failures": len(items),
                    "peak_in_window": count,
                    "window_seconds": cfg.window,
                    "window_start": span[0].isoformat() if span else None,
                    "window_end": span[1].isoformat() if span else None,
                    "usernames": users[:50],
                },
            )
        )
    return findings


def detect_spray(events: List[Event], cfg: Config) -> List[Finding]:
    groups: Dict[str, List[Event]] = {}
    for event in events:
        if event.action == "fail" and event.src_ip:
            groups.setdefault(event.src_ip, []).append(event)
    findings: List[Finding] = []
    for ip, items in groups.items():
        items.sort(key=lambda e: e.ts)
        window = timedelta(seconds=cfg.spray_window)
        start = 0
        for end, moment in enumerate(items):
            while items[start].ts < moment.ts - window:
                start += 1
            chunk = items[start : end + 1]
            users = {e.user for e in chunk if e.user}
            if len(users) < cfg.spray_users:
                continue
            if max([sum(1 for e in chunk if e.user == u) for u in users]) > 5:
                continue
            findings.append(
                Finding(
                    rule="password-spray",
                    title="Password spray from %s" % ip,
                    severity="high",
                    summary="%s tried %d different usernames with few attempts each inside %d minutes: "
                    "the pattern of a spray attack rather than a single-account brute force."
                    % (ip, len(users), cfg.spray_window // 60),
                    recommendation="Block the source, enable fail2ban or sshguard with a per-source rule, and review the "
                    "targeted accounts for weak passwords.",
                    evidence=[ev(e) for e in chunk[: cfg.max_evidence]],
                    details={"src_ip": ip, "usernames": sorted(users)[:50], "window_seconds": cfg.spray_window},
                )
            )
            break
    return findings


def detect_distributed(events: List[Event], cfg: Config) -> List[Finding]:
    groups: Dict[str, List[Event]] = {}
    for event in events:
        if event.action == "fail" and event.user:
            groups.setdefault(event.user, []).append(event)
    findings: List[Finding] = []
    for user, items in groups.items():
        items.sort(key=lambda e: e.ts)
        window = timedelta(seconds=cfg.spray_window)
        start = 0
        for end, moment in enumerate(items):
            while items[start].ts < moment.ts - window:
                start += 1
            chunk = items[start : end + 1]
            ips = {e.src_ip for e in chunk if e.src_ip}
            if len(ips) < cfg.distributed_ips:
                continue
            findings.append(
                Finding(
                    rule="distributed-account-attack",
                    title="Account %s attacked from %d addresses" % (user, len(ips)),
                    severity="high",
                    summary="%d failed logins for '%s' came from %d distinct addresses within %d minutes, "
                    "which points to a distributed attack on one account."
                    % (len(chunk), user, len(ips), cfg.spray_window // 60),
                    recommendation="Check the account's password strength and MFA state, block the source ranges, "
                    "and consider a temporary AllowUsers restriction.",
                    evidence=[ev(e) for e in chunk[: cfg.max_evidence]],
                    details={"user": user, "addresses": sorted(ips)[:50], "failures": len(chunk)},
                )
            )
            break
    return findings


def detect_success_after_failure(events: List[Event], cfg: Config) -> List[Finding]:
    findings: List[Finding] = []
    window = timedelta(seconds=cfg.success_window)
    failures = [e for e in events if e.action == "fail" and e.src_ip]
    for event in events:
        if event.action != "success" or not event.src_ip:
            continue
        same_pair = [
            f for f in failures
            if f.src_ip == event.src_ip and f.user == event.user and timedelta(0) <= event.ts - f.ts <= window
        ]
        if len(same_pair) >= 3:
            findings.append(
                Finding(
                    rule="success-after-failures",
                    title="Login to '%s' from %s succeeded after %d failures" % (event.user, event.src_ip, len(same_pair)),
                    severity="critical",
                    summary="%d failed logins for '%s' from %s in the %d minutes before a successful %s login. "
                    "Treat the account as possibly compromised until proven otherwise."
                    % (len(same_pair), event.user, event.src_ip, cfg.success_window // 60, event.detail or "password"),
                    recommendation="Reset the account's credentials, review what it did after the login, "
                    "check for added keys or cron jobs, and require MFA.",
                    evidence=[ev(e) for e in same_pair[-cfg.max_evidence :]] + [ev(event)],
                    details={"user": event.user, "src_ip": event.src_ip, "failures_before": len(same_pair),
                             "login_method": event.detail},
                )
            )
            continue
        hostile = {f.src_ip for f in failures if timedelta(0) <= event.ts - f.ts <= timedelta(seconds=3600)}
        if event.src_ip in hostile and event.src_ip not in {f.src_ip for f in same_pair}:
            users_hit = sorted({f.user for f in failures
                                if f.src_ip == event.src_ip and timedelta(0) <= event.ts - f.ts <= timedelta(seconds=3600)})
            if len(users_hit) >= 3:
                findings.append(
                    Finding(
                        rule="login-from-attacking-address",
                        title="Login from an address attacking other accounts",
                        severity="high",
                        summary="%s logged in as '%s' within an hour of failing against %d other accounts from the same address."
                        % (event.src_ip, event.user, len(users_hit)),
                        recommendation="Verify this login with the account owner. If it is unexpected, treat the host as "
                        "compromised and reset the account.",
                        evidence=[ev(event)],
                        details={"user": event.user, "src_ip": event.src_ip, "other_accounts": users_hit[:50]},
                    )
                )
    return findings


def detect_first_seen(events: List[Event], known_ips: Optional[set]) -> Tuple[List[Finding], set]:
    successes = [e for e in events if e.action == "success" and e.src_ip]
    seen = {e.src_ip for e in successes}
    if known_ips is None:
        return [], seen
    findings: List[Finding] = []
    failures = [e for e in events if e.action == "fail" and e.src_ip]
    for event in successes:
        if event.src_ip in known_ips:
            continue
        prior_failures = [f for f in failures if f.src_ip == event.src_ip]
        severity = "high" if prior_failures else "medium"
        findings.append(
            Finding(
                rule="first-seen-source",
                title="Login from a first-seen address %s" % event.src_ip,
                severity=severity,
                summary="'%s' logged in from %s, which is not in the baseline of known source addresses%s."
                % (event.user, event.src_ip,
                   " and had %d failed attempts before it" % len(prior_failures) if prior_failures else ""),
                recommendation="Confirm the login with the user. If it is unexpected, block the address and reset the account.",
                evidence=[ev(event)] + [ev(f) for f in prior_failures[:4]],
                details={"user": event.user, "src_ip": event.src_ip, "prior_failures": len(prior_failures)},
            )
        )
    return findings, seen | set(known_ips)


def detect_geo(events: List[Event], labels: "LabelMap", expected: Sequence[str], cfg: Config) -> List[Finding]:
    successes = [e for e in events if e.action == "success" and e.src_ip and labels.lookup(e.src_ip)]
    if not successes:
        return []
    findings: List[Finding] = []
    if expected:
        wanted = {item.lower() for item in expected}
        for event in successes:
            try:
                address = ipaddress.ip_address(event.src_ip or "")
            except ValueError:
                continue
            if address.is_private or address.is_loopback or address.is_link_local:
                continue
            label = labels.lookup(event.src_ip or "") or ""
            country = label.split("/")[0].strip().lower()
            if country in wanted:
                continue
            findings.append(
                Finding(
                    rule="unexpected-location",
                    title="Login from unexpected location: %s" % label,
                    severity="high",
                    summary="'%s' logged in from %s (%s), outside the expected locations (%s)."
                    % (event.user, event.src_ip, label, ", ".join(expected)),
                    recommendation="Confirm with the account owner whether travel or a VPN explains this. "
                    "If not, reset the account and review its activity.",
                    evidence=[ev(event)],
                    details={"user": event.user, "src_ip": event.src_ip, "label": label},
                )
            )
    by_user: Dict[str, List[Event]] = {}
    for event in successes:
        by_user.setdefault(event.user or "", []).append(event)
    for user, items in by_user.items():
        items.sort(key=lambda e: e.ts)
        for previous, current in zip(items, items[1:]):
            if previous.src_ip == current.src_ip:
                continue
            first = labels.lookup(previous.src_ip or "") or ""
            second = labels.lookup(current.src_ip or "") or ""
            if not first or not second:
                continue
            if first.split("/")[0] == second.split("/")[0]:
                continue
            gap = (current.ts - previous.ts).total_seconds() / 60.0
            if gap > cfg.travel_window:
                continue
            findings.append(
                Finding(
                    rule="impossible-travel",
                    title="Account '%s' used from two locations %d minutes apart" % (user, int(gap)),
                    severity="high",
                    summary="'%s' logged in from %s (%s) and then from %s (%s) %d minutes later."
                    % (user, previous.src_ip, first, current.src_ip, second, int(gap)),
                    recommendation="Confirm with the account owner. Two distant locations in this window usually means "
                    "shared or stolen credentials.",
                    evidence=[ev(previous), ev(current)],
                    details={"user": user, "minutes": int(gap), "first": first, "second": second,
                             "src_ip": current.src_ip},
                )
            )
    return findings


def dedupe(findings: List[Finding]) -> List[Finding]:
    """Drop lower-signal findings that repeat a stronger one for the same source."""
    spray_ips = {f.details.get("src_ip") for f in findings if f.rule == "password-spray"}
    confirmed = {f.details.get("src_ip") for f in findings
                 if f.rule in ("success-after-failures", "login-from-attacking-address")}
    kept: List[Finding] = []
    for finding in findings:
        ip = finding.details.get("src_ip")
        if finding.rule == "ssh-brute-force" and ip in spray_ips:
            continue
        if finding.rule in ("unexpected-location", "root-login") and ip in confirmed:
            continue
        kept.append(finding)
    return kept


def detect_root_login(events: List[Event]) -> List[Finding]:
    findings: List[Finding] = []
    for event in events:
        if event.action != "success" or event.user != "root":
            continue
        method = (event.detail or "").lower()
        findings.append(
            Finding(
                rule="root-login",
                title="Direct root login over SSH",
                severity="medium" if "password" in method else "low",
                summary="root logged in directly from %s using %s." % (event.src_ip or "a local session", method or "an unknown method"),
                recommendation="Set PermitRootLogin prohibit-password or no and use a named account with sudo.",
                evidence=[ev(event)],
                details={"src_ip": event.src_ip, "method": method},
            )
        )
    return findings


def detect_web(events: List[Event], cfg: Config) -> List[Finding]:
    login_re = re.compile(cfg.web_login_path)
    groups: Dict[str, List[Event]] = {}
    for event in events:
        if event.service != "web" or event.action != "web_auth_fail":
            continue
        if not login_re.search(event.path or ""):
            continue
        groups.setdefault(event.src_ip or "", []).append(event)
    findings: List[Finding] = []
    for ip, items in groups.items():
        items.sort(key=lambda e: e.ts)
        count, span = sliding_window([e.ts for e in items], timedelta(seconds=cfg.window))
        if count < cfg.web_threshold:
            continue
        paths = sorted({e.path or "" for e in items})[:20]
        findings.append(
            Finding(
                rule="web-login-brute-force",
                title="Web login brute force from %s" % ip,
                severity=escal("medium", max(1, count // cfg.web_threshold)),
                summary="%d rejected requests (401/403) to login pages from %s, %d of them inside %d minutes."
                % (len(items), ip, count, cfg.window // 60),
                recommendation="Rate-limit the login endpoint at the web server or WAF, add a captcha or lockout, "
                "and block the source if the traffic is not legitimate.",
                evidence=[ev(e) for e in items[: cfg.max_evidence]],
                details={"src_ip": ip, "rejected": len(items), "peak_in_window": count, "paths": paths},
            )
        )
    return findings


def detect_enumeration(events: List[Event], cfg: Config) -> List[Finding]:
    groups: Dict[str, List[Event]] = {}
    for event in events:
        if event.action == "fail" and event.src_ip and event.detail == "invalid user":
            groups.setdefault(event.src_ip, []).append(event)
    findings: List[Finding] = []
    for ip, items in groups.items():
        items.sort(key=lambda e: e.ts)
        window = timedelta(seconds=cfg.spray_window)
        start = 0
        for end, moment in enumerate(items):
            while items[start].ts < moment.ts - window:
                start += 1
            chunk = items[start : end + 1]
            users = {e.user for e in chunk if e.user}
            if len(users) < cfg.enum_users:
                continue
            findings.append(
                Finding(
                    rule="username-enumeration",
                    title="Username enumeration from %s" % ip,
                    severity="medium",
                    summary="%s tried %d usernames that do not exist on this host within %d minutes."
                    % (ip, len(users), cfg.spray_window // 60),
                    recommendation="Block the source and consider fail2ban with a low retry count; "
                    "nonexistent usernames should not be confirmed by the login prompt.",
                    evidence=[ev(e) for e in chunk[: cfg.max_evidence]],
                    details={"src_ip": ip, "usernames": sorted(users)[:50]},
                )
            )
            break
    return findings


class LabelMap:
    """CIDR -> label lookup from a user-supplied CSV. Longest prefix wins."""

    def __init__(self, rows: Sequence[Tuple[str, str]]):
        self.entries = []
        for cidr, label in rows:
            try:
                network = ipaddress.ip_network(cidr.strip(), strict=False)
            except ValueError:
                continue
            self.entries.append((network, label.strip()))
        self.entries.sort(key=lambda item: item[0].prefixlen, reverse=True)

    @classmethod
    def from_csv(cls, path: str) -> "LabelMap":
        rows: List[Tuple[str, str]] = []
        with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
            for record in csv.reader(handle):
                if not record or len(record) < 2:
                    continue
                first = record[0].strip()
                if not first or first.startswith("#"):
                    continue
                if first.lower() in ("cidr", "network", "range"):
                    continue
                rows.append((first, record[1]))
        return cls(rows)

    def lookup(self, address: str) -> Optional[str]:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return None
        for network, label in self.entries:
            if ip.version == network.version and ip in network:
                return label
        return None


# --------------------------------------------------------------------------
# Ingest
# --------------------------------------------------------------------------

DEFAULT_LOGS = ("/var/log/auth.log", "/var/log/secure", "/var/log/messages")


def file_looks_web(path: str) -> bool:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for _ in range(20):
                line = handle.readline()
                if not line:
                    break
                if WEB_LINE.match(line):
                    return True
    except OSError:
        return False
    return False


def ingest_file(path: str, label: str, args: argparse.Namespace, cfg: Config) -> Tuple[List[Event], FileInfo]:
    info = FileInfo(path=path, label=label)
    events: List[Event] = []
    resolver = TimeResolver(args.year, args.tz)
    want_web = (not args.no_web) and file_looks_web(path)
    login_re = re.compile(cfg.web_login_path)
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for line_no, raw in enumerate(handle, 1):
                digest.update(raw)
                info.lines += 1
                event = parse_line(raw.decode("utf-8", "replace"), resolver, label, line_no, login_re, want_web)
                if event is not None:
                    events.append(event)
                    info.parsed += 1
    except OSError as exc:
        info.error = str(exc)
    info.sha256 = digest.hexdigest()
    return events, info


def ingest_stdin(args: argparse.Namespace, cfg: Config) -> Tuple[List[Event], FileInfo]:
    info = FileInfo(path="<stdin>", label="<stdin>")
    events: List[Event] = []
    resolver = TimeResolver(args.year, args.tz)
    login_re = re.compile(cfg.web_login_path)
    digest = hashlib.sha256()
    for line_no, line in enumerate(sys.stdin, 1):
        digest.update(line.encode("utf-8", "replace"))
        info.lines += 1
        event = parse_line(line, resolver, "<stdin>", line_no, login_re, not args.no_web)
        if event is not None:
            events.append(event)
            info.parsed += 1
    info.sha256 = digest.hexdigest()
    return events, info


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule, f.title))


def severity_counts(findings: Sequence[Finding]) -> Dict[str, int]:
    counts = {name: 0 for name in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def top_sources(events: Sequence[Event], limit: int = 10) -> List[Dict[str, object]]:
    stats: Dict[str, Dict[str, object]] = {}
    for event in events:
        if not event.src_ip:
            continue
        row = stats.setdefault(event.src_ip, {"src_ip": event.src_ip, "failures": 0, "logins": 0, "usernames": set()})
        if event.action in FAIL_ACTIONS:
            row["failures"] = int(row["failures"]) + 1
            if event.user:
                row["usernames"].add(event.user)  # type: ignore[union-attr]
        elif event.action in SUCCESS_ACTIONS:
            row["logins"] = int(row["logins"]) + 1
    rows = []
    for row in stats.values():
        rows.append({
            "src_ip": row["src_ip"],
            "failures": row["failures"],
            "logins": row["logins"],
            "usernames": sorted(row["usernames"])[:10],  # type: ignore[arg-type]
        })
    rows.sort(key=lambda r: (-int(r["failures"]), -int(r["logins"])))
    return rows[:limit]


def render_text(report: Dict[str, object]) -> str:
    out: List[str] = []
    scope = report["scope"]
    counts = report["counts"]
    findings: List[Dict[str, object]] = report["findings"]
    out.append("Tito LogEye %s" % report["version"])
    out.append("Host: %s   Generated: %s" % (report["host"], report["generated_at"]))
    out.append("Reviewed: %d file(s), %d lines, %d events"
               % (len(scope["files"]), scope["lines"], scope["events"]))
    if scope.get("first_event"):
        out.append("Log time range: %s -> %s" % (scope["first_event"], scope["last_event"]))
    out.append("")
    out.append("Failed authentications: %d   Successful logins: %d   sudo failures: %d   web rejections: %d"
               % (counts["failed_auth"], counts["successful_logins"], counts["sudo_failures"], counts["web_rejected"]))
    out.append("Distinct source addresses: %d" % counts["distinct_sources"])
    out.append("")
    if not findings:
        out.append("No findings at the configured thresholds.")
    else:
        by_sev = severity_counts_from_report(findings)
        out.append("Findings: " + "  ".join("%s=%d" % (k.upper(), v) for k, v in by_sev.items() if v))
        out.append("")
        for index, finding in enumerate(findings, 1):
            out.append("[%d] %s  %s" % (index, SEVERITY_LABEL.get(finding["severity"], finding["severity"]), finding["title"]))
            out.append("    %s" % finding["summary"])
            details = finding.get("details") or {}
            if details.get("src_ip"):
                out.append("    Source: %s" % details["src_ip"])
            for item in (finding.get("evidence") or [])[:3]:
                out.append("    evidence: %s:%s  %s" % (item["source"], item["line"], item["text"][:160]))
            out.append("    fix: %s" % finding["recommendation"])
            out.append("")
    sources = report.get("top_sources") or []
    if sources:
        out.append("Top source addresses")
        for row in sources:
            out.append("  %-16s failures=%-5d logins=%-4d users=%s"
                       % (row["src_ip"], row["failures"], row["logins"], ",".join(row["usernames"][:4])))
        out.append("")
    out.append("Read-only: no file was modified and no network request was made.")
    return "\n".join(out)


def severity_counts_from_report(findings: Sequence[Dict[str, object]]) -> Dict[str, int]:
    counts = {name: 0 for name in SEVERITY_ORDER}
    for finding in findings:
        severity = str(finding["severity"])
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def md_escape(text: str) -> str:
    return text.replace("|", "\\|")


def render_markdown(report: Dict[str, object]) -> str:
    scope = report["scope"]
    counts = report["counts"]
    findings: List[Dict[str, object]] = report["findings"]
    out: List[str] = []
    out.append("# %s" % (report.get("title") or "Authentication log review"))
    out.append("")
    if report.get("client"):
        out.append("**Client:** %s  " % report["client"])
    out.append("**Host:** %s  " % report["host"])
    out.append("**Generated:** %s  " % report["generated_at"])
    out.append("**Tool:** Tito LogEye %s" % report["version"])
    out.append("")
    out.append("## Summary")
    out.append("")
    out.append("| Severity | Findings |")
    out.append("| --- | --- |")
    for name in ("critical", "high", "medium", "low", "info"):
        out.append("| %s | %d |" % (name.capitalize(), severity_counts_from_report(findings)[name]))
    out.append("")
    out.append("%d log lines from %d file(s) were reviewed, covering %d authentication events%s."
               % (scope["lines"], len(scope["files"]), scope["events"],
                  " between %s and %s" % (scope["first_event"], scope["last_event"]) if scope.get("first_event") else ""))
    out.append("")
    out.append("| Metric | Count |")
    out.append("| --- | --- |")
    out.append("| Failed authentications | %d |" % counts["failed_auth"])
    out.append("| Successful logins | %d |" % counts["successful_logins"])
    out.append("| sudo failures | %d |" % counts["sudo_failures"])
    out.append("| Rejected web login requests | %d |" % counts["web_rejected"])
    out.append("| Distinct source addresses | %d |" % counts["distinct_sources"])
    out.append("")
    out.append("## Findings")
    out.append("")
    if not findings:
        out.append("No activity crossed the detection thresholds in this period.")
        out.append("")
    for index, finding in enumerate(findings, 1):
        out.append("### %d. %s - %s" % (index, str(finding["severity"]).upper(), finding["title"]))
        out.append("")
        out.append(str(finding["summary"]))
        out.append("")
        details = finding.get("details") or {}
        interesting = {k: v for k, v in details.items() if v not in (None, "", [], {})}
        if interesting:
            out.append("| Detail | Value |")
            out.append("| --- | --- |")
            for key, value in interesting.items():
                rendered = ", ".join(str(v) for v in value) if isinstance(value, list) else str(value)
                out.append("| %s | %s |" % (md_escape(key), md_escape(rendered)[:300]))
            out.append("")
        evidence = finding.get("evidence") or []
        if evidence:
            out.append("Evidence:")
            out.append("")
            out.append("| Time | Source | Line | Event |")
            out.append("| --- | --- | --- | --- |")
            for item in evidence:
                out.append("| %s | %s | %s | `%s` |" % (item["time"], md_escape(str(item["source"])), item["line"],
                                                       md_escape(str(item["text"])[:200])))
            out.append("")
        out.append("**Recommended fix:** %s" % finding["recommendation"])
        out.append("")
    sources = report.get("top_sources") or []
    if sources:
        out.append("## Top source addresses")
        out.append("")
        out.append("| Address | Failures | Logins | Usernames tried |")
        out.append("| --- | --- | --- | --- |")
        for row in sources:
            out.append("| %s | %d | %d | %s |" % (row["src_ip"], row["failures"], row["logins"],
                                                  md_escape(", ".join(row["usernames"][:5]))))
        out.append("")
    out.append("## What was reviewed")
    out.append("")
    out.append("| File | Lines | Parsed events | SHA-256 |")
    out.append("| --- | --- | --- | --- |")
    for item in scope["files"]:
        out.append("| %s | %d | %d | `%s` |" % (md_escape(str(item["path"])), item["lines"], item["parsed"],
                                                 str(item["sha256"])[:32] or "n/a"))
    out.append("")
    out.append("## Method and limits")
    out.append("")
    out.append("- Logs were read only. Nothing on the host was modified and no network request was made.")
    out.append("- Detection thresholds: %d failures in %d minutes from one address, %d usernames sprayed in %d minutes, "
               "%d addresses against one account, %d rejected web login requests in %d minutes."
               % (report["settings"]["brute_threshold"], report["settings"]["window"] // 60,
                  report["settings"]["spray_users"], report["settings"]["spray_window"] // 60,
                  report["settings"]["distributed_ips"], report["settings"]["web_threshold"],
                  report["settings"]["window"] // 60))
    out.append("- Geolocation is not built in. Location findings depend on the CIDR-to-label file supplied for this review.")
    out.append("- A missing finding means the reviewed files did not show that behaviour, not that it never happened. "
               "Logs rotate: cover the full retention window for a complete picture.")
    out.append("")
    return "\n".join(out)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def resolve_timezone(name: Optional[str]) -> timezone:
    if not name:
        local = datetime.now().astimezone().tzinfo
        return local if isinstance(local, timezone) else timezone.utc
    try:
        from zoneinfo import ZoneInfo  # type: ignore
    except ImportError:  # pragma: no cover - Python < 3.9
        raise SystemExit("logeye: --tz needs Python 3.9+ (zoneinfo)")
    try:
        return ZoneInfo(name)  # type: ignore[return-value]
    except Exception:
        raise SystemExit("logeye: unknown timezone %r" % name)


def load_baseline(path: str) -> set:
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    ips = data.get("known_ips") if isinstance(data, dict) else data
    if not isinstance(ips, list):
        raise SystemExit("logeye: baseline %s has no known_ips list" % path)
    return {str(ip) for ip in ips}


def save_baseline(path: str, ips: set, host: str, generated_at: str) -> None:
    payload = {
        "tool": "Tito LogEye",
        "version": VERSION,
        "host": host,
        "generated_at": generated_at,
        "known_ips": sorted(ips),
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logeye",
        description="Read-only authentication log triage: password guessing, spray, and logins from unusual places.",
    )
    parser.add_argument("paths", nargs="*", help="log files to read (default: /var/log/auth.log, /var/log/secure)")
    parser.add_argument("--since", help="only events at or after this time (YYYY-MM-DD or 'YYYY-MM-DD HH:MM')")
    parser.add_argument("--until", help="only events at or before this time")
    parser.add_argument("--tz", help="IANA timezone for logs without one, e.g. Africa/Cairo")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog lines without one")
    parser.add_argument("--window", type=int, default=600, help="detection window in seconds (default 600)")
    parser.add_argument("--brute-threshold", type=int, default=10, help="failures per source inside the window (default 10)")
    parser.add_argument("--spray-users", type=int, default=10, help="distinct usernames per source for a spray (default 10)")
    parser.add_argument("--spray-window", type=int, default=3600, help="window for spray and distributed checks (default 3600)")
    parser.add_argument("--distributed-ips", type=int, default=8, help="distinct addresses against one account (default 8)")
    parser.add_argument("--success-window", type=int, default=1800, help="lookback before a successful login (default 1800)")
    parser.add_argument("--web-threshold", type=int, default=20, help="rejected web login requests per source (default 20)")
    parser.add_argument("--enum-users", type=int, default=15, help="invalid usernames per source for enumeration (default 15)")
    parser.add_argument("--travel-window", type=int, default=60, help="minutes between two distant logins to flag (default 60)")
    parser.add_argument("--web-login-path", default=Config.web_login_path, help="regex matching web login paths")
    parser.add_argument("--no-web", action="store_true", help="do not parse web access logs")
    parser.add_argument("--geo-csv", help="CSV of cidr,label for location checks (your own mapping, no lookups)")
    parser.add_argument("--expected-label", action="append", default=[], help="expected location label; repeatable")
    parser.add_argument("--baseline", help="JSON baseline of known source addresses from an earlier run")
    parser.add_argument("--save-baseline", help="write the source addresses seen in this run to this JSON file")
    parser.add_argument("--max-evidence", type=int, default=6, help="evidence lines kept per finding (default 6)")
    parser.add_argument("--client", help="client name shown in the Markdown report")
    parser.add_argument("--title", default="Authentication log review", help="report title")
    parser.add_argument("--json", dest="json_path", help="write the full report as JSON to this path")
    parser.add_argument("--markdown", dest="markdown_path", help="write a client-ready Markdown report to this path")
    parser.add_argument("--fail-on", default="none", choices=["none", "low", "medium", "high", "critical"],
                        help="exit with status 2 if a finding at or above this severity exists")
    parser.add_argument("--version", action="version", version="Tito LogEye %s" % VERSION)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    tz = resolve_timezone(args.tz)
    args.tz = tz  # resolved tzinfo used by the parsers
    cfg = Config(
        window=args.window,
        brute_threshold=args.brute_threshold,
        spray_users=args.spray_users,
        spray_window=args.spray_window,
        distributed_ips=args.distributed_ips,
        success_window=args.success_window,
        web_threshold=args.web_threshold,
        enum_users=args.enum_users,
        travel_window=args.travel_window,
        max_evidence=args.max_evidence,
        web_login_path=args.web_login_path,
    )

    paths = list(args.paths)
    if not paths:
        paths = [path for path in DEFAULT_LOGS if os.path.exists(path)]
        if not paths and sys.stdin.isatty():
            print("logeye: no log files given and none of %s exist. Pass log paths or pipe logs on stdin."
                  % ", ".join(DEFAULT_LOGS), file=sys.stderr)
            return 1

    events: List[Event] = []
    files: List[FileInfo] = []
    if paths:
        for path in paths:
            file_events, info = ingest_file(path, os.path.basename(path), args, cfg)
            if info.error:
                print("logeye: cannot read %s: %s" % (path, info.error), file=sys.stderr)
            events.extend(file_events)
            files.append(info)
    else:
        file_events, info = ingest_stdin(args, cfg)
        events.extend(file_events)
        files.append(info)

    if args.since:
        start = parse_when(args.since, tz)
        events = [e for e in events if e.ts >= start]
    if args.until:
        end = parse_when(args.until, tz)
        events = [e for e in events if e.ts <= end]
    events.sort(key=lambda e: e.ts)

    if not events:
        print("logeye: no authentication events found in the input.", file=sys.stderr)

    findings: List[Finding] = []
    findings.extend(detect_brute_force(events, cfg))
    findings.extend(detect_spray(events, cfg))
    findings.extend(detect_distributed(events, cfg))
    findings.extend(detect_success_after_failure(events, cfg))
    findings.extend(detect_root_login(events))
    findings.extend(detect_enumeration(events, cfg))
    if not args.no_web:
        findings.extend(detect_web(events, cfg))

    known = load_baseline(args.baseline) if args.baseline else None
    first_seen, observed = detect_first_seen(events, known)
    findings.extend(first_seen)

    labels = LabelMap.from_csv(args.geo_csv) if args.geo_csv else None
    if labels is not None:
        findings.extend(detect_geo(events, labels, args.expected_label, cfg))
        for finding in findings:
            ip = finding.details.get("src_ip")
            if ip and "location" not in finding.details:
                label = labels.lookup(str(ip))
                if label:
                    finding.details["location"] = label

    findings = sort_findings(dedupe(findings))
    counts = {
        "failed_auth": sum(1 for e in events if e.action in FAIL_ACTIONS),
        "successful_logins": sum(1 for e in events if e.action in SUCCESS_ACTIONS),
        "sudo_failures": sum(1 for e in events if e.action in ("sudo_fail", "denied")),
        "web_rejected": sum(1 for e in events if e.action == "web_auth_fail"),
        "distinct_sources": len({e.src_ip for e in events if e.src_ip}),
    }
    generated_at = datetime.now(tz).isoformat(timespec="seconds")
    host = socket.gethostname()
    report = {
        "tool": "Tito LogEye",
        "version": VERSION,
        "generated_at": generated_at,
        "host": host,
        "title": args.title,
        "client": args.client or "",
        "scope": {
            "files": [info.__dict__ for info in files],
            "lines": sum(info.lines for info in files),
            "events": len(events),
            "first_event": events[0].ts.isoformat() if events else None,
            "last_event": events[-1].ts.isoformat() if events else None,
            "since": args.since,
            "until": args.until,
        },
        "counts": counts,
        "findings": [finding.__dict__ for finding in findings],
        "top_sources": top_sources(events),
        "settings": {
            "window": cfg.window,
            "brute_threshold": cfg.brute_threshold,
            "spray_users": cfg.spray_users,
            "spray_window": cfg.spray_window,
            "distributed_ips": cfg.distributed_ips,
            "success_window": cfg.success_window,
            "web_threshold": cfg.web_threshold,
            "enum_users": cfg.enum_users,
            "travel_window": cfg.travel_window,
        },
        "baseline_used": args.baseline or None,
    }

    print(render_text(report))

    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, default=str)
            handle.write("\n")
        print("\nJSON report written to %s" % args.json_path)
    if args.markdown_path:
        with open(args.markdown_path, "w", encoding="utf-8") as handle:
            handle.write(render_markdown(report))
            handle.write("\n")
        print("Markdown report written to %s" % args.markdown_path)
    if args.save_baseline:
        save_baseline(args.save_baseline, observed, host, generated_at)
        print("Baseline written to %s (%d known addresses)" % (args.save_baseline, len(observed)))

    if args.fail_on != "none":
        limit = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f.severity, 9) <= limit for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:  # pragma: no cover
        sys.exit(0)
