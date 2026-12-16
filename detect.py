"""Triage OpenSSH sign-ins from a saved Linux authentication log."""
import argparse
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address
import json
from pathlib import Path
import re

SAMPLE = Path(__file__).resolve().parent / "auth.log"
LOGIN = re.compile(
    r"^(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)"
    r"\s+(?P<host>\S+) sshd(?:-session)?(?:\[\d+\])?: "
    r"(?P<result>Failed|Accepted) (?P<method>password|publickey|keyboard-interactive(?:/pam)?) "
    r"for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d{1,5})(?:\s|$)"
)


def parse_line(line, number, year):
    """Ignore unrelated messages. In particular, don't count 'Invalid user' twice."""
    match = LOGIN.match(line)
    if not match:
        return None
    data = match.groupdict()
    stamp = data["stamp"]
    if stamp[0].isalpha():
        when = datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S")
        when = when.replace(tzinfo=timezone.utc)
    else:
        when = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        if when.tzinfo is None:
            raise ValueError("ISO timestamps need an offset")
        when = when.astimezone(timezone.utc)
    port = int(data["port"])
    if not 1 <= port <= 65535:
        raise ValueError("invalid source port")
    return {
        "line": number, "time": when.isoformat(), "host": data["host"].lower(),
        "user": data["user"], "src": str(ip_address(data["ip"])), "port": port,
        "result": data["result"].lower(), "method": data["method"],
        "invalid_user": bool(data["invalid"]),
    }


def find_alerts(events, threshold, seconds):
    """One alert per burst. An accepted sign-in ends that key's burst."""
    window = timedelta(seconds=seconds)
    pending = defaultdict(deque)
    active = {}
    alerts = []
    for event in events:
        key = event["host"], event["src"], event["user"]
        now = datetime.fromisoformat(event["time"])
        recent = pending[key]
        while recent and now - recent[0][0] > window:
            recent.popleft()
        if not recent:
            active.pop(key, None)

        if event["result"] == "accepted":
            if key in active:
                alert = active.pop(key)
                alert["accepted_line"] = event["line"]
                alert["priority"] = "high"
            pending.pop(key, None)
            continue

        recent.append((now, event["line"]))
        if key in active:
            active[key]["failure_lines"].append(event["line"])
        elif len(recent) >= threshold:
            alert = {
                "host": key[0], "src": key[1], "user": key[2],
                "trigger_line": event["line"], "priority": "medium",
                "failure_lines": [line for _, line in recent], "accepted_line": None,
            }
            alerts.append(alert)
            active[key] = alert
    return alerts


def analyze(path, year=2026, threshold=5, seconds=300):
    if min(threshold, seconds) < 1 or not 1 <= year <= 9999:
        raise ValueError("choose a positive threshold, window and valid year")
    raw = Path(path).read_bytes()
    events, rejected = [], []
    lines = raw.decode("utf-8-sig", errors="replace").splitlines()
    for number, line in enumerate(lines, 1):
        try:
            event = parse_line(line, number, year)
        except ValueError:
            rejected.append(number)
            continue
        if event:
            events.append(event)
    events.sort(key=lambda e: (datetime.fromisoformat(e["time"]), e["line"]))
    return {
        "schema": "ssh.v1", "sha256": sha256(raw).hexdigest(), "lines": len(lines),
        "ignored": len(lines) - len(events) - len(rejected), "rejected_lines": rejected,
        "rule": {"threshold": threshold, "window_seconds": seconds, "syslog_year": year},
        "events": events, "alerts": find_alerts(events, threshold, seconds),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, nargs="?", default=SAMPLE)
    parser.add_argument("--year", type=int, default=2026, help="year for UTC syslog lines")
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window", type=int, default=300, help="seconds, inclusive")
    parser.add_argument("--out", type=Path, default=Path("output/ssh.json"))
    args = parser.parse_args()
    try:
        if args.log.resolve() == args.out.resolve():
            raise ValueError("choose an output separate from the input")
        report = analyze(args.log, args.year, args.threshold, args.window)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"{len(report['events'])} sign-ins | alerts={len(report['alerts'])} | "
          f"{report['ignored']} ignored | {len(report['rejected_lines'])} rejected")
    for alert in report["alerts"]:
        outcome = (f"accepted on line {alert['accepted_line']}"
                   if alert["accepted_line"] else "no matching success")
        print(f"{alert['priority'].upper():6}  {alert['user']}@{alert['host']}  "
              f"{alert['src']}  {len(alert['failure_lines'])} failures, {outcome}")
    print(f"Evidence saved to {args.out}")


if __name__ == "__main__":
    main()
