# 🍯 AI Honeypot Server — HONEYPOT//SOC

A fake server that lets attackers in — and records everything they try.
Defensive, synthetic-only: every credential, file and payload is a decoy.
No real secrets, no real network exposure, no offensive capability.

## What it does
- **Fake SSH shell** — accepts weak credentials on purpose, serves a decoy
  filesystem (`/etc/passwd`, `.env.example` with fake keys), canned responses.
- **Fake HTTP surface** — `/admin`, `/.env`, `/wp-admin` decoys; SQLi probes classified.
- **Session recording** — every command/request logged with response, timestamp, channel.
- **MITRE ATT&CK mapping** — 12 detection rules across Discovery, Execution,
  Persistence, Privilege Escalation, C2, Exfiltration, Defense Evasion, Impact.
- **Risk scoring + fingerprint** — severity-weighted score (0–100), verdict
  LOW/MEDIUM/HIGH/CRITICAL, SHA-256 session fingerprint for IOC sharing.
- **Terminal SOC UI** (`index.html`) — scanline terminal aesthetic, live attack
  replay, risk gauge, MITRE heat chips. Different from a normal dashboard on purpose.

## Measured results (synthetic demo, `python3 honeypot.py`)
- 2 sessions (1 SSH + 1 HTTP), **17 events** recorded
- **11 MITRE techniques** detected: T1033, T1046, T1048, T1053, T1059, T1070,
  T1083, T1105, T1110, T1190, T1548
- SSH attacker risk **100/100 CRITICAL**, fingerprint `3283454269d2`
- HTTP prober risk 16/100 MEDIUM, fingerprint `cd2c4a92831d`
- **7/7 tests pass** (`python3 -m unittest discover -s tests -v`)

## Run
```bash
python3 honeypot.py                 # synthetic attacker report (JSON)
python3 -m unittest discover -s tests -v
open index.html                     # SOC replay UI
```

## Interview line
"A honeypot turns the attacker into the sensor: instead of guessing how
they'll attack, you give them a decoy that records their exact playbook,
mapped to MITRE, with zero real assets at risk."

## Safety
Synthetic data only (TEST-NET IPs 203.0.113.0/24, 198.51.100.0/24).
Never deploy a honeypot on a production network without isolation,
egress controls and legal review.
