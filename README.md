# SIEM Threat Detection Lab: Real-Time Log Analysis with Splunk (QRadar alternative)

| | |
|---|---|
| **Name** | Omar Osama Moghazi |
| **Program** | SOC Diploma |
| **Institute / Instructor** | INS / Abdelrahman Raslan |
| **Date** | December 2026 |
| **Lab date** | 2026-12-03 |

The task is in [REQUIREMENTS.md](REQUIREMENTS.md). This README is the step-by-step record of the lab: set-up, six custom detection rules, six simulated attacks, one false positive and its fix.

## Lab overview

| Item | Value |
|---|---|
| Objective | Collect logs centrally, write correlation rules, simulate attacks and investigate the alerts |
| SIEM | Splunk Enterprise 10.6 in Docker (QRadar CE needs 24 GB RAM / 250 GB disk; the laptop has 16 GB). The brief allows an alternative SIEM. |
| Log sources | Linux sshd (`ubuntu-srv`), pfSense firewall filterlog (`pfsense-fw`), two Windows hosts (`WIN10-CLIENT`, `DC01`) |
| Data | 4,601 events in the test run |
| Network | 192.168.56.0/24, attacker host 192.168.56.100 |

![Lab architecture](screenshots/01-lab-architecture.png)

## Step 1: Start the SIEM

```bash
cd splunk-lab
docker compose --env-file splunk.env up -d   # http://localhost:8000
```

Splunk container healthy; web UI, HEC (8088) and management API (8089) reachable.

## Step 2: Create indexes and inputs

```bash
python splunk_setup.py   # indexes lab_syslog, wineventlog, soc_alerts; UDP 1514; HEC token
```

Inputs created. The first attempt to send Windows events failed with `Incorrect index` because the HEC token was not allowed to write to `wineventlog`. Fixed by updating the token's index list.

![Events per source](screenshots/03-events-per-source.png)

## Step 3: Create the six rules

```bash
python p4_rules.py   # R1-R6, every minute, window 5 min, throttle 60 min
```

Six alerts created with actions: Triggered Alerts, notable event to index `soc_alerts`, e-mail (no SMTP in the lab).

![Rules as scheduled alerts](screenshots/02-rules-as-scheduled-alerts.png)

### Rule documentation

All rules run every minute over a 5-minute window, with a 60-minute throttle.

| Rule | Name | Log source | Logic | MITRE |
|---|---|---|---|---|
| R1 | Excessive Login Failures (Brute Force) | `lab_syslog` (sshd) | `Failed password` events, 2-minute buckets per source IP, 10 or more failures | T1110.001 |
| R2 (v2) | Login Success After Brute Force (Unauthorized Access) | `lab_syslog` (sshd) | Successful login preceded by 10 or more failures from the same source in the previous 2 minutes (`streamstats`) | T1078 |
| R3 | Horizontal/Vertical Port Scan | `lab_syslog` (pfSense filterlog) | Blocked traffic, 30 or more distinct destination ports from one source to one destination in 1 minute | T1046 |
| R4 | Possible SYN Flood / DoS | `lab_syslog` (pfSense filterlog) | Passed packets with the SYN flag, 2,000 or more per destination IP:port in 1 minute | T1498 |
| R5 | Malware Detected by Defender | `wineventlog` | Defender events 1116 / 1117 | T1204.002 |
| R6 | Privileged Login Outside Business Hours | `wineventlog` | Event 4624 for `administrator` / `labadmin` outside 08:00-18:00 | T1078.002 |

## Step 4: Run the attack simulations

```bash
python run_incidents.py   # writes incident_times.csv
```

Six attacks sent 150 s apart with normal traffic in between, from 19:29:54 to 19:42:42 UTC.

## Incident reports

### Incident 1: SSH brute force (R1)

```bash
qradar_log_simulator.py --scenario bruteforce
```

Started 19:29:54 UTC, alert at 19:32:01 UTC (time to detect 2 min 08 s). 25 `Failed password` events for user `labuser` from 192.168.56.100 inside one 2-minute bucket (threshold 10). The delay came from Splunk's scheduler starting the newly created alerts at 19:32; there were no runs at 19:30 or 19:31.

![R1 result](screenshots/04-r1-ssh-brute-force.png)

### Incident 2: Port scan (R3)

```bash
qradar_log_simulator.py --scenario portscan
```

Started 19:32:30 UTC, alert at 19:33:01 UTC (32 s). 200 distinct destination ports blocked from 192.168.56.100 to 192.168.56.20 in one minute (threshold 30).

![R3 result](screenshots/05-r3-port-scan.png)

### Incident 3: SYN flood (R4)

```bash
qradar_log_simulator.py --scenario dos
```

Started 19:35:03 UTC, alert at 19:36:00 UTC (58 s). 3,036 SYN packets to 192.168.56.20:80 inside one minute (threshold 2,000): 3,000 from the flood plus 36 normal connections from 192.168.56.40, from 3,001 distinct source IPs.

![R4 result](screenshots/06-r4-syn-flood.png)

### Incident 4: Malware, EICAR (R5)

```bash
windows_event_simulator.py malware
```

Started 19:37:35 UTC, alert at 19:38:00 UTC (26 s). Defender reported `Virus:DOS/EICAR_Test_File` in `C:\Users\jdoe\Downloads\invoice.com` for `LAB\jdoe` on WIN10-CLIENT. Actions: Detected, then Quarantine.

![R5 result](screenshots/07-r5-malware-eicar.png)

### Incident 5: Login after brute force (R2)

```bash
qradar_log_simulator.py --scenario success
```

Started 19:40:06 UTC, alert at 19:41:00 UTC (55 s). 15 failures followed by 1 successful login for `labuser` from 192.168.56.100: the account is compromised.

![R2 result](screenshots/08-r2-login-after-brute-force.png)

### Incident 6: Off-hours admin login (R6)

```bash
windows_event_simulator.py offhours
```

Started 19:42:42 UTC, alert at 19:43:01 UTC (19 s). Event 4624 for `administrator` on DC01 from 192.168.56.100 at 19:42:42 UTC, outside business hours (08:00-18:00).

![R6 result](screenshots/09-r6-off-hours-admin-login.png)

## Review of triggered alerts

```
Activity -> Triggered Alerts
index=soc_alerts | table _time rule severity attack
```

Repeats were throttled. The list also contains three `MISP` alerts that belong to an earlier lab.

![Triggered alerts](screenshots/10-triggered-alerts.png)

## False-positive hunt and tuning (R2)

```
index=_internal sourcetype=scheduler savedsearch_name="P4-*" result_count>0
```

R2 fired at 19:35:00, before Incident 5. The source was the legitimate user `jdoe` (192.168.56.40) with 10 typos and 10 logins spread over 5 minutes. R2 v1 ignored the order and timing of failures and success.

**Fix (R2 v2):** `python tune_r2.py`: a success must be preceded by 10 or more failures from the same source in the previous 2 minutes (`streamstats`).

**Re-test (19:46:30-19:53:30 UTC):** first 5 minutes of the exact pattern that caused the false positive (one failure and one login every 30 s); R2 v2 ran 5 times with 0 results. Then the brute-force-then-success attack started at 19:51:30; R2 v2 fired at 19:52:01 (31 s) with one result: `192.168.56.100`, 15 failures, user `labuser`. The next run's duplicate was suppressed by the throttle. The attack is still detected and the false positive is gone.

![R2 re-test](screenshots/11-r2-retest.png)

## MITRE ATT&CK mapping

| # | Attack | Rule | Tactic | Technique |
|---|---|---|---|---|
| 1 | SSH brute force | R1 | Credential Access | T1110.001 Brute Force: Password Guessing |
| 2 | Port scan | R3 | Discovery | T1046 Network Service Discovery |
| 3 | SYN flood | R4 | Impact | T1498 Network Denial of Service |
| 4 | Malware (EICAR) | R5 | Execution | T1204.002 User Execution: Malicious File |
| 5 | Login after brute force | R2 | Initial Access / Persistence / Privilege Escalation / Defense Evasion | T1078 Valid Accounts |
| 6 | Off-hours admin login | R6 | Initial Access / Persistence / Privilege Escalation / Defense Evasion | T1078.002 Valid Accounts: Domain Accounts |

## Results summary

| # | Attack | Rule | Time to detect |
|---|---|---|---|
| 1 | SSH brute force | R1 | 2 min 08 s |
| 2 | Port scan | R3 | 0 min 32 s |
| 3 | SYN flood | R4 | 0 min 58 s |
| 4 | Malware | R5 | 0 min 26 s |
| 5 | Login after brute force | R2 | 0 min 55 s |
| 6 | Off-hours admin | R6 | 0 min 19 s |

6 of 6 attacks detected; mean time to detect 0 min 53 s; false positives: 1 in R2 v1, 0 after tuning.

## Recommendations

| Incident | Corrective action | Preventive measures |
|---|---|---|
| SSH brute force (R1) | Block the source IP at the firewall; review the targeted account | Key-based SSH only, disable password and root login, fail2ban or rate limiting, restrict SSH to VPN / allow-listed IPs, MFA |
| Port scan (R3) | Block the scanning source; check whether any probed port answered | IPS on the firewall, network segmentation, close unused services, keep the scan rule tuned |
| SYN flood (R4) | Rate-limit or block the flood sources; confirm the service recovered | SYN cookies, connection limits on pfSense, upstream DDoS protection / CDN, threshold tuned from a traffic baseline |
| Malware (R5) | Confirm the quarantine, scan the host, find how the file arrived (Downloads folder) | Email and web filtering, block double-extension / `.com` executables, EDR, user awareness training |
| Login after brute force (R2) | Treat the account as compromised: reset password, kill sessions, review post-login activity, block the source | MFA, account lockout policy, alert escalation for a success after failures |
| Off-hours admin login (R6) | Verify with the administrator; if not legitimate, disable the account and investigate | Remove routine use of the built-in administrator account, MFA and privileged access management, logon-hour restrictions |

## Problems met and how they were solved

- QRadar CE could not run on the laptop (24 GB RAM needed): used Splunk, as the brief allows.
- HEC rejected Windows events (`Incorrect index`): added `wineventlog` to the token's allowed indexes.
- Collector script read formatted times: switched to epoch times from the scheduler log.
- False positive in R2: added a 2-minute sequence condition and re-tested.

## Repository layout

```
README.md          lab walkthrough, rules, incident reports, MITRE mapping, recommendations
REQUIREMENTS.md    the project brief
screenshots/       all lab screenshots (referenced from the README)
docs/              Project_4_SIEM_Lab.pdf, the lab walkthrough PDF (cover filled in, plus MITRE, rule documentation and recommendations pages)
```
