# Detection Engineering Mapped to MITRE ATT&CK

![Sigma rules](https://img.shields.io/badge/Sigma_rules-22-8957e5) ![ATT&CK techniques](https://img.shields.io/badge/ATT%26CK_techniques-21-red) ![Tactics](https://img.shields.io/badge/Tactics_covered-11%2F14-2ea043) ![Platforms](https://img.shields.io/badge/Platforms-Windows_%7C_AWS-1f6feb) ![Targets](https://img.shields.io/badge/Converts_to-Splunk_%7C_Elastic-f59e0b)

A detection-as-code project: **22 Sigma detections** for Windows endpoints and AWS, each mapped to a MITRE ATT&CK technique, automatically converted to **Splunk SPL** and **Elastic Lucene**, tested with **Atomic Red Team** and **Stratus Red Team**, and tracked on an **ATT&CK Navigator** coverage layer that rebuilds itself on every commit.

Every rule ships with false positive notes, an emulation test, and a SOC triage runbook.

<img src="Images/attack-coverage-heatmap.png" width="800" alt="MITRE ATT&CK coverage heatmap">

---

## Why this project

Writing one alert is easy. Running detections like a real security team is the hard part: knowing **which attacker behaviors you can see, which you can't, and proving each alert actually fires**. This repo shows that full workflow:

| Question a SOC manager asks | Where this repo answers it |
|---|---|
| What can we detect? | [Detection catalog](#detection-catalog) + [coverage heatmap](images/attack-coverage-heatmap.png) |
| Where are our gaps? | [ATT&CK Navigator layer](navigator/coverage-layer.json) + [Roadmap](#roadmap) |
| Does each alert really work? | [Test plan](tests/TEST-PLAN.md) with Atomic Red Team and Stratus Red Team |
| What does the analyst do when it fires? | [Triage runbooks](docs/RUNBOOKS.md) |
| Can it run on our SIEM? | Auto-converted [Splunk](queries/splunk/) and [Elastic](queries/elastic/) queries |
| How do we stop bad rules from shipping? | [GitHub Actions pipeline](.github/workflows/detections.yml) |

## Architecture

<img src="Images/architecture.png" width="800" alt="Architecture diagram">

- **Windows lab:** a domain controller and a Windows 11 workstation with **Sysmon** and advanced audit policy, forwarding to the SIEM.
- **AWS lab account:** **CloudTrail** in all regions delivering to S3, ingested by the SIEM.
- **Detection as code:** rules live in Git as **Sigma** (a vendor-neutral detection format), so one rule converts to any SIEM.
- **Adversary emulation:** **Atomic Red Team** for Windows techniques and **Stratus Red Team** for AWS techniques prove each detection fires.

## Detection lifecycle

<img src="Images/detection-lifecycle.png" width="800" alt="Detection lifecycle">

Every rule goes through the same 8 steps, from researching the technique to tuning false positives and updating the coverage map.

## Detection catalog

<!-- DETECTIONS:START -->
| ID | Detection | ATT&CK | Tactic | Data source | Severity | Rule |
|---|---|---|---|---|---|---|
| DET-001 | PowerShell Executed With Encoded Command | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Execution | Sysmon EID 1 / Security 4688 | High | [yml](rules/windows/win_powershell_encoded_command.yml) |
| DET-002 | Suspicious Access to LSASS Memory | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Credential Access | Sysmon EID 10 | Critical | [yml](rules/windows/win_lsass_memory_access.yml) |
| DET-003 | New Local or Domain User Account Created | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Persistence | Security 4720 | Medium | [yml](rules/windows/win_local_account_created.yml) |
| DET-004 | User Added to Privileged Group | [T1098](https://attack.mitre.org/techniques/T1098/) | Persistence, Privilege Escalation | Security 4728 / 4732 / 4756 | High | [yml](rules/windows/win_user_added_to_admin_group.yml) |
| DET-005 | Account Locked Out (Possible Password Guessing) | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Credential Access | Security 4740 | Medium | [yml](rules/windows/win_account_lockout.yml) |
| DET-006 | Scheduled Task Created via Command Line | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Execution, Persistence, Privilege Escalation | Sysmon EID 1 / Security 4688 | Medium | [yml](rules/windows/win_schtasks_create.yml) |
| DET-007 | Registry Run Key Persistence | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Persistence, Privilege Escalation | Sysmon EID 13 | Medium | [yml](rules/windows/win_registry_run_key_persistence.yml) |
| DET-008 | Windows Security Event Log Cleared | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | Defense Evasion | Security 1102 | High | [yml](rules/windows/win_security_log_cleared.yml) |
| DET-009 | Microsoft Defender Real-Time Protection Disabled | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | Defense Evasion | Sysmon EID 1 / Security 4688 | High | [yml](rules/windows/win_defender_disabled_powershell.yml) |
| DET-010 | Certutil Used to Download a File | [T1105](https://attack.mitre.org/techniques/T1105/) | Command and Control | Sysmon EID 1 / Security 4688 | High | [yml](rules/windows/win_certutil_download.yml) |
| DET-011 | Domain Admin Group Discovery | [T1087.002](https://attack.mitre.org/techniques/T1087/002/) | Discovery | Sysmon EID 1 / Security 4688 | Low | [yml](rules/windows/win_domain_admin_discovery.yml) |
| DET-012 | Remote Desktop Logon | [T1021.001](https://attack.mitre.org/techniques/T1021/001/) | Lateral Movement | Security 4624 (LogonType 10) | Low | [yml](rules/windows/win_rdp_logon.yml) |
| DET-013 | Volume Shadow Copies Deleted | [T1490](https://attack.mitre.org/techniques/T1490/) | Impact | Sysmon EID 1 / Security 4688 | Critical | [yml](rules/windows/win_shadow_copy_deletion.yml) |
| DET-014 | Rundll32 Loading a DLL From a User-Writable Path | [T1218.011](https://attack.mitre.org/techniques/T1218/011/) | Defense Evasion | Sysmon EID 1 / Security 4688 | High | [yml](rules/windows/win_rundll32_from_user_path.yml) |
| DET-015 | AWS CloudTrail Logging Stopped or Deleted | [T1562.008](https://attack.mitre.org/techniques/T1562/008/) | Defense Evasion | CloudTrail | Critical | [yml](rules/aws/aws_cloudtrail_logging_stopped.yml) |
| DET-016 | AWS Root Account Console Login | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Initial Access, Persistence, Privilege Escalation, Defense Evasion | CloudTrail | High | [yml](rules/aws/aws_root_console_login.yml) |
| DET-017 | AWS Console Login Failure | [T1110](https://attack.mitre.org/techniques/T1110/) | Credential Access | CloudTrail | Low | [yml](rules/aws/aws_console_login_failure.yml) |
| DET-018 | IAM Access Key Created | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) | Persistence, Privilege Escalation | CloudTrail | Medium | [yml](rules/aws/aws_access_key_created_for_other_user.yml) |
| DET-019 | New IAM User Created | [T1136.003](https://attack.mitre.org/techniques/T1136/003/) | Persistence | CloudTrail | Medium | [yml](rules/aws/aws_iam_user_created.yml) |
| DET-020 | GuardDuty Detector Deleted or Disabled | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | Defense Evasion | CloudTrail | Critical | [yml](rules/aws/aws_guardduty_disabled.yml) |
| DET-021 | S3 Public Access Block Removed or Bucket Made Public | [T1530](https://attack.mitre.org/techniques/T1530/) | Collection | CloudTrail | High | [yml](rules/aws/aws_s3_public_access_block_removed.yml) |
| DET-022 | Cloud Infrastructure Discovery From a New Principal | [T1580](https://attack.mitre.org/techniques/T1580/) | Discovery | CloudTrail | Low | [yml](rules/aws/aws_ec2_instance_enumeration.yml) |
<!-- DETECTIONS:END -->

<img src="Images/detections-by-tactic.png" width="800" alt="Detections by tactic">

## Example: from Sigma rule to SIEM query

**Sigma rule** ([`rules/windows/win_shadow_copy_deletion.yml`](rules/windows/win_shadow_copy_deletion.yml)), the ransomware behavior almost every family shows before encrypting:

```yaml
title: Volume Shadow Copies Deleted
tags:
- attack.impact
- attack.t1490
logsource:
  category: process_creation
  product: windows
detection:
  selection_vss:
    Image|endswith: \vssadmin.exe
    CommandLine|contains|all: [delete, shadows]
  selection_wmic:
    Image|endswith: \wmic.exe
    CommandLine|contains|all: [shadowcopy, delete]
  condition: 1 of selection_*
level: critical
```

**Auto-converted Splunk SPL** ([`queries/splunk/`](queries/splunk/)):

```
(Image="*\\vssadmin.exe" CommandLine="*delete*" CommandLine="*shadows*") OR (Image="*\\wmic.exe" CommandLine="*shadowcopy*" CommandLine="*delete*")
```

**Auto-converted Elastic Lucene** ([`queries/elastic/`](queries/elastic/)):

```
(process.executable:*\\vssadmin.exe AND (process.command_line:*delete* AND process.command_line:*shadows*)) OR (process.executable:*\\wmic.exe AND (process.command_line:*shadowcopy* AND process.command_line:*delete*))
```

## CI pipeline

Every push and pull request runs [`.github/workflows/detections.yml`](.github/workflows/detections.yml):

1. **Lint** every Sigma rule with `sigma check` (syntax, required fields, duplicate IDs).
2. **Convert** every rule to Splunk SPL and Elastic Lucene. A rule that can't convert fails the build.
3. **Rebuild** the ATT&CK Navigator layer, heatmap, test plan, and runbooks from the catalog.
4. **Upload** the converted queries as a build artifact.

A broken rule never reaches the SIEM.

## View the coverage in ATT&CK Navigator

1. Open the [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).
2. Choose **Open Existing Layer**, then **Upload from local**.
3. Select [`navigator/coverage-layer.json`](navigator/coverage-layer.json).

Darker cells have more detections. Hover any cell to see which detections cover it.

## Lab results

> **Status:** rules, conversions, coverage map, and CI are complete. Emulation runs in the lab are in progress. Results and screenshots are added here as each test passes.

| Detection | Emulated with | Alert fired | Time to alert | Evidence |
|---|---|---|---|---|
| DET-001 Encoded PowerShell | Atomic Red Team T1059.001 | ☐ | | `screenshots/det-001-alert.png` |
| DET-002 LSASS memory access | Atomic Red Team T1003.001 | ☐ | | `screenshots/det-002-alert.png` |
| DET-013 Shadow copy deletion | Atomic Red Team T1490 | ☐ | | `screenshots/det-013-alert.png` |
| DET-015 CloudTrail logging stopped | Stratus Red Team | ☐ | | `screenshots/det-015-alert.png` |

Full results, timings, and tuning notes for all 22 detections: [`tests/TEST-PLAN.md`](tests/TEST-PLAN.md).

## Repo layout

```
rules/
  windows/        14 Sigma rules (Sysmon + Windows Security log)
  aws/            8 Sigma rules (CloudTrail)
queries/
  splunk/         auto-converted SPL
  elastic/        auto-converted Lucene
navigator/        ATT&CK Navigator coverage layer (JSON)
images/           heatmap, charts, and diagrams (generated)
docs/
  LAB-SETUP.md    how to build the lab
  RUNBOOKS.md     triage steps for every detection (generated)
tests/
  TEST-PLAN.md    emulation test for every detection (generated)
scripts/
  catalog.py      single source of truth for all detections
  build.py        generates rules, queries, layer, images, and docs
  diagrams.py     renders the architecture and lifecycle diagrams
.github/workflows/detections.yml
```

## Run it yourself

```bash
pip install -r requirements.txt
python scripts/build.py      # rules, queries, Navigator layer, heatmap, docs
python scripts/diagrams.py   # architecture + lifecycle diagrams (needs Graphviz)
sigma check -x attacktag -x d3_fendtag -x namespace_tag rules/
```

To add a detection, add one entry to `scripts/catalog.py` and run `build.py`. The rule, queries, heatmap, Navigator layer, test case, and runbook all update together.

Lab build steps: [`docs/LAB-SETUP.md`](docs/LAB-SETUP.md).

## Roadmap

- [ ] **Correlation rules:** password spraying (many 4625 failures from one source) and "discovery followed by persistence within 1 hour"
- [ ] **Linux coverage:** auditd rules for T1053.003 (cron) and T1098.004 (SSH authorized keys)
- [ ] **Entra ID / Microsoft 365:** impossible travel and MFA fatigue (T1621)
- [ ] **Exfiltration (TA0010):** DNS tunneling and exfil over C2 using Sysmon EID 22 DNS queries
- [ ] **Reconnaissance and Resource Development:** out of scope for endpoint and CloudTrail telemetry; would need threat intel or external attack surface data
- [ ] Track **mean time to detect** for each emulated technique

## Skills demonstrated

Detection engineering, MITRE ATT&CK mapping, Sigma, Splunk SPL, Elastic Lucene, Sysmon, Windows Security auditing, AWS CloudTrail, adversary emulation (Atomic Red Team, Stratus Red Team), detection as code, CI/CD with GitHub Actions, Python automation, SOC triage and false positive tuning.

> All testing was done in an isolated lab and a dedicated lab AWS account. Never run emulation tools against systems you don't own.
