# SSH Brute Force Detector

**SOC lab 01 / 03** · Python 3.10+ · Standard library · Offline

A deployment account fails five SSH sign-ins in 115 seconds. Eighteen seconds later the same server accepts a password from the same address. Which event changes the investigation?

This detector reads an OpenSSH log, groups failures by server, source IP and account, and preserves the exact lines behind each alert. The sample uses fictional systems. The program never connects to a server or changes firewall rules.

## Run the investigation

From this directory, run the following commands. On Windows, `py` can replace `python`.

```sh
python detect.py
python -m unittest discover -v
```

| Priority | Account and host | Source | Evidence in [auth.log](auth.log) | Triage |
| --- | --- | --- | --- | --- |
| High | deploy@jump-01 | 203.0.113.42 | Lines 4–8 failed, line 9 accepted | Verify the change window and review the session |
| Medium | backup@files-02 | 198.51.100.77 | Lines 11–15 failed for an invalid user | Check recurrence and confirm log coverage |
| No alert | lina@jump-01 | 192.0.2.18 | One failure followed by a key login | Below threshold |

The default run parses **13 sign-ins from 15 lines**. A cron message and a separate “Invalid user” notice are ignored. Counting both the notice and the password failure on that connection would inflate the total.

## How the rule works

1. [`parse_line`](detect.py) extracts the UTC time, account, source IP and port, method, result and host. Events sort by time, then by file position.
2. [`find_alerts`](detect.py) keeps a queue per host, source and account. On each event it drops failures older than 300 seconds. Five failures inside that inclusive window open a medium alert.
3. Further failures extend that burst while the gaps stay within the window. An accepted login on the same key within 300 seconds of the latest failure raises it to high and ends the burst. An idle gap longer than the window starts a fresh count.
4. `output/ssh.json` contains the rule settings, input SHA-256, parsed events, skipped counts, rejected line numbers and alerts. The first alert fires on line 8. Line 9 changes the priority.

## Test a different hypothesis

```sh
python detect.py auth.log --year 2026 --threshold 6 --out output/six.json
python detect.py auth.log --window 90 --out output/short.json
```

Six failures leaves **zero alerts**. A 90-second window leaves **one medium alert** because the backup failures span 83 seconds. Both changes miss the successful follow-up on the deployment account. Reducing alert volume alone would hide the more urgent case.

## Triage limits

A successful authentication establishes access. The account owner or change record can establish whether it was expected. A shared address, stale automation or mistyped credentials can explain a burst. Verify the account owner and compare the session with approved activity before recommending containment.

Use single-year English syslog in UTC (`--year` defaults to 2026) or ISO 8601 timestamps with offsets. Split year boundaries first. This batch rule can miss attempts spread across many accounts or addresses. It counts repeated log lines as separate events, so avoid overlapping exports. Keep private logs and generated reports out of version control.

## Project notes

Part of a three-lab security operations study. The project idea comes from [CarterPerez-dev’s Cybersecurity Projects](https://github.com/CarterPerez-dev/Cybersecurity-Projects#projects). This implementation, its synthetic evidence and its tests were developed with OpenAI Codex. No upstream source code or production records are included.

[SSH detection](https://github.com/dtd4559-Typhoon/ssh-brute-force-detector) · [Packet analysis](https://github.com/dtd4559-Typhoon/network-traffic-analyzer) · [SIEM dashboard](https://github.com/dtd4559-Typhoon/siem-dashboard)
