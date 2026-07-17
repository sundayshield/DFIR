# Boogeyman 3 — TryHackMe Capstone Write-Up

> **Platform:** TryHackMe · **Category:** DFIR / Threat Hunting / Lateral Movement / Ransomware · **Type:** Capstone · **Difficulty:** Hard · **Status:** ✅ Completed

---

## Table of Contents

- [Scenario](#scenario)
- [Tools & Artifacts](#tools--artifacts)
- [Phase 1 — Initial Access](#phase-1--initial-access-phishing--iso-payload)
- [Phase 2 — Stage 1 Payload Execution](#phase-2--stage-1-payload-execution)
- [Phase 3 — Privilege Escalation](#phase-3--privilege-escalation-uac-bypass)
- [Phase 4 — Credential Dumping](#phase-4--credential-dumping-mimikatz)
- [Phase 5 — Lateral Movement](#phase-5--lateral-movement)
- [Phase 6 — Domain Controller Compromise](#phase-6--domain-controller-compromise--ransomware)
- [Full Attack Chain](#full-attack-chain)
- [IOC Summary](#ioc-summary)
- [Challenges](#challenges--how-i-solved-them)
- [Key Learnings](#key-learnings)
- [Capstone Comparison](#capstone-comparison-all-four)
- [Real-World Application](#real-world-application)
- [Next Steps](#next-steps)
- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [References](#references)

---

## Scenario

**Primary Victim:** Evan Hutchinson — CEO  
**Secondary Victim:** WKSTN-1327 (lateral movement target)  
**Incident Period:** August 29–30, 2023  
**Investigation Tool:** Elastic SIEM (full investigation)

The attacker did not target the CEO directly from the start. They first compromised an employee's system and **waited** — operating silently until the right moment to expand the attack toward the highest-value target in the organization.

On August 29, 2023, the CEO received a phishing email with a PDF attachment. The "PDF" was embedded inside an **ISO payload** and was actually an **HTML Application (HTA)** file — a filetype capable of executing code while appearing to be a document.

Over 48 hours, the attacker moved from initial access on the CEO's workstation to credential dumping, lateral movement to a second machine, domain controller compromise, and ransomware deployment.

> **Analyst note:** This attack demonstrates **patient, deliberate threat actor behavior** — the hallmark of an advanced persistent threat (APT). The attacker established a foothold first, waited, then escalated when conditions were favorable. Every connected system in an organization is a potential stepping stone.

---

## Tools & Artifacts

| Tool | Purpose |
|------|---------|
| **Elastic SIEM** | Full investigation — process logs, command-line analysis, lateral movement tracing |

**Investigation approach:** All phases of this investigation were conducted entirely within Elastic. No external forensic tools were required — the SIEM log data was sufficient to reconstruct the complete attack chain from initial access to ransomware deployment.

---

## Elastic Investigation Methodology

Before diving into phases, the core filtering approach used throughout this investigation:

```
# Scope investigation to primary victim
user.name: "Evan Hutchinson"

# View process execution timeline in descending order
Field: process.command_line
Sort: @timestamp (descending)

# Filter for executable files
process.command_line: *.exe*

# Filter for specific download sources
process.command_line: *github*

# Filter for credential-related activity
process.command_line: *ntlm*

# Filter for PowerShell scripts
process.command_line: *.ps1* OR *cat*
```

> **Key technique:** Sorting the command-line timeline in descending order allowed each attacker action to be traced sequentially — establishing which process followed which and building the full execution chain chronologically.

---

## Phase 1 — Initial Access: Phishing + ISO Payload

**Date:** August 29, 2023

### Phishing Lure

| Field | Detail |
|-------|--------|
| Target | Evan Hutchinson — CEO |
| Delivery | Phishing email |
| Attachment | `projectfinancialsummary_q3.pdf` |
| Actual file type | HTML Application (HTA) embedded inside an ISO |

### How the ISO Payload Works

The attacker delivered the payload as an **ISO file** — a disk image format. When mounted on Windows, ISO files appear as a drive. Inside the ISO was what appeared to be a PDF but was actually an **HTA (HTML Application)** file.

HTA files execute using `mshta.exe` — a legitimate Windows binary. They can run scripts (VBScript, JavaScript) with elevated trust, bypassing many standard security controls that would flag a `.js` or `.vbs` file.

> **Why ISO?** Email security gateways often scan common attachment types (.exe, .zip, .doc). ISO files frequently bypass these filters. Mounting an ISO requires no special software on modern Windows — it opens with a double-click, making it a seamless delivery vehicle for malicious payloads.

---

## Phase 2 — Stage 1 Payload Execution

**Tool:** Elastic (process.command_line, timestamp descending)

### Step 1 — File Implant via xcopy

After the HTA executed, the first attacker action was copying the payload to a local directory:

```cmd
"C:\Windows\System32\xcopy.exe" /s /i /e /h D:\review.dat C:\Users\EVAN~1.HUT\AppData\Local\Temp\review.dat
```

| Parameter | Meaning |
|-----------|---------|
| `/s` | Copy directories and subdirectories |
| `/i` | Assume destination is a directory |
| `/e` | Copy all subdirectories (including empty ones) |
| `/h` | Copy hidden and system files |
| `D:\review.dat` | Source — the mounted ISO drive |
| `C:\Users\EVAN~1.HUT\AppData\Local\Temp\` | Destination — Temp folder (commonly used by attackers to avoid scrutiny) |

### Step 2 — DLL Execution via rundll32

The copied file was then executed as a DLL:

```cmd
"C:\Windows\System32\rundll32.exe" D:\review.dat,DllRegisterServer
```

`rundll32.exe` is a legitimate Windows binary used to execute DLL functions. Here it was abused to run the malicious `review.dat` — a **LOLBin (Living Off the Land Binary)** technique that avoids spawning a suspicious new executable.

### Step 3 — Scheduled Task for Persistence

The payload created a scheduled task named **Review** — ensuring `review.dat` would re-execute automatically on reboot or logon, establishing persistent access from the first moment of compromise.

**C2 communication:** The implanted file communicated outbound on:

```
165.232.170.151:80
```

---

## Phase 3 — Privilege Escalation: UAC Bypass

**Tool:** Elastic (filter: `*.exe*`)

To gain Administrator-level privileges without triggering a UAC (User Account Control) prompt, the attacker executed:

```
fodhelper.exe
```

`fodhelper.exe` is a legitimate Windows binary that runs with high integrity by default and can be abused to bypass UAC — allowing the attacker to elevate privileges silently without the user seeing a UAC dialog box.

> **Why fodhelper?** It is a well-documented UAC bypass that works on many Windows versions. Because it is a signed Windows binary, it is trusted by the OS and many security tools. The attacker used it specifically to avoid triggering any privilege escalation alert.

---

## Phase 4 — Credential Dumping: Mimikatz

**Tool:** Elastic (filter: `*github*`)

With elevated privileges established, the attacker downloaded a credential dumping tool:

```
https://github.com/gentilkiwi/mimikatz/releases/download/2.2.0-20220919/mimikatz_trunk.zip
```

**Tool:** Mimikatz — one of the most widely used post-exploitation tools for extracting credentials from Windows memory (LSASS process), including plaintext passwords, NTLM hashes, and Kerberos tickets.

### Credentials Harvested

**Filter used:**
```
process.command_line: *ntlm*
```

| Field | Value |
|-------|-------|
| Username | `itadmin` |
| NTLM Hash | `F84769D250EB95EB2D7D8B4A1C5613F2` |

> **NTLM hash significance:** In Windows environments, NTLM hashes can be used directly for authentication without knowing the plaintext password — a technique known as **Pass-the-Hash**. The attacker did not need to crack this hash to use it.

---

## Phase 5 — Lateral Movement

**Tool:** Elastic (filters: `*ps1*`, `*cat*`, `*ntlm*`)

### Step 1 — Remote File Share Enumeration

Using the harvested `itadmin` credentials, the attacker enumerated accessible network file shares, targeting:

```
IT_Automation.ps1
```

**Filter used:**
```
process.command_line: *.ps1* OR *cat*
```

Inside the PowerShell automation script, the attacker found a second set of credentials:

| Field | Value |
|-------|-------|
| Domain | `QUICKLOGISTICS` |
| Username | `allan.smith` |
| Password | `Tr!ckyP@ssw0rd987` |

> Credentials stored inside automation scripts are a common misconfiguration in enterprise environments. IT automation scripts frequently contain hardcoded credentials for service accounts — making them high-value targets once an attacker has read access to a file share.

### Step 2 — Move to Second Machine

Using the `allan.smith` credentials, the attacker moved laterally to:

```
Hostname: WKSTN-1327
```

**Initial process on second machine:**

```
wsmprovhost.exe
```

`wsmprovhost.exe` is the Windows Remote Management (WinRM) host process — its presence as the parent process confirms the attacker accessed WKSTN-1327 via **WinRM remote execution**, using the newly obtained credentials.

### Step 3 — Credential Dumping on Second Machine

After establishing access to WKSTN-1327, the attacker repeated the credential dumping process — extracting credentials from the second machine to continue escalating access toward the domain controller.

---

## Phase 6 — Domain Controller Compromise & Ransomware

### DCSync Attack

With domain-level credentials obtained, the attacker performed a **DCSync attack** — a technique that replicates the behavior of a domain controller syncing with another DC, allowing the attacker to request and receive all password hashes from Active Directory without needing direct access to the DC's disk or memory.

The attacker effectively obtained **every credential hash in the domain** — including Domain Admin accounts.

### Ransomware Deployment

With full domain control achieved, the attacker downloaded and executed the ransomware binary on the second machine:

```
ransomboogey.exe
```

**Attack objective achieved:** Full domain compromise followed by ransomware deployment — the maximum-impact outcome of this intrusion.

---

## Full Attack Chain

```
[Pre-attack]  Attacker compromises employee system
              Waits silently — observes environment
                        ↓
[Aug 29 — Phase 1]  Phishing email → CEO (Evan Hutchinson)
              Attachment: projectfinancialsummary_q3.pdf (HTA inside ISO)
              HTA executes via mshta.exe
                        ↓
[Phase 2]     xcopy: D:\review.dat → AppData\Local\Temp\
              rundll32.exe executes review.dat,DllRegisterServer
              Scheduled task created: "Review" (persistence)
              C2 beacon: 165.232.170.151:80
                        ↓
[Phase 3]     fodhelper.exe → UAC bypass → Administrator privileges
                        ↓
[Phase 4]     Mimikatz downloaded from GitHub
              LSASS dumped → itadmin NTLM hash extracted
              itadmin : F84769D250EB95EB2D7D8B4A1C5613F2
                        ↓
[Phase 5]     IT_Automation.ps1 accessed via file share enumeration
              allan.smith : Tr!ckyP@ssw0rd987 discovered
              Lateral movement → WKSTN-1327 via WinRM (wsmprovhost.exe)
              Credential dumping repeated on second machine
                        ↓
[Aug 30 — Phase 6]  DCSync attack → all domain hashes obtained
              ransomboogey.exe downloaded and executed
              ✅ Full domain compromise + ransomware deployed
```

---

## IOC Summary

| IOC Type | Value |
|----------|-------|
| Primary victim | Evan Hutchinson — CEO |
| Secondary victim | WKSTN-1327 (allan.smith) |
| Incident period | August 29–30, 2023 |
| Phishing attachment | `projectfinancialsummary_q3.pdf` |
| Actual payload type | HTA (HTML Application) inside ISO |
| Stage 1 payload | `review.dat` (DLL) |
| Payload drop path | `C:\Users\EVAN~1.HUT\AppData\Local\Temp\review.dat` |
| Persistence | Scheduled task: `Review` |
| C2 server | `165.232.170.151:80` |
| UAC bypass tool | `fodhelper.exe` |
| Credential dumper | `mimikatz_trunk.zip` (GitHub) |
| Harvested credential 1 | `itadmin` : `F84769D250EB95EB2D7D8B4A1C5613F2` (NTLM) |
| Lateral movement protocol | WinRM (`wsmprovhost.exe`) |
| Compromised script | `IT_Automation.ps1` |
| Harvested credential 2 | `QUICKLOGISTICS\allan.smith` : `Tr!ckyP@ssw0rd987` |
| Second machine | `WKSTN-1327` |
| Ransomware binary | `ransomboogey.exe` |
| Attack technique | DCSync (domain hash replication) |

---

## Challenges & How I Solved Them

**Challenge 1 — Distinguishing normal from malicious process activity**

With a large volume of process execution logs, identifying which binaries represented attacker activity — versus legitimate system processes — required understanding what normal Windows process behavior looks like. Knowing that `fodhelper.exe` is a UAC bypass technique, for example, is not obvious without prior study.

**Resolution:** Built on knowledge from previous capstones and TryHackMe rooms. Pattern recognition developed across Tempest, Boogeyman 1, and Boogeyman 2 accelerated the identification of suspicious processes here. Each investigation compounds into the next.

**Challenge 2 — Tracing the lateral movement chain**

Following the attacker from the CEO's machine to WKSTN-1327 to the domain controller across two days of logs required careful chronological filtering. Understanding which credential was used where, and which machine each action originated from, demanded sustained attention to timestamps and user context fields.

**Resolution:** Anchored every query to a specific `user.name` or hostname, then traced forward chronologically. Switching context between machines required resetting the filter scope — a discipline that prevented evidence from one machine being mistakenly attributed to another.

---

## Key Learnings

1. **Every initial access can escalate to catastrophic impact.** This attack started with one phishing email to one user. Forty-eight hours later, the attacker had dumped every credential hash in the domain and deployed ransomware. The entry point is rarely where the damage ends.

2. **Patient attackers are the most dangerous.** The attacker sat silently in a compromised employee system before striking. Not every compromise announces itself immediately. Threat hunting — proactively searching for attacker presence — is as important as alert response.

3. **Credentials stored in scripts are a critical vulnerability.** `IT_Automation.ps1` containing `allan.smith`'s credentials was the bridge that enabled lateral movement. Hardcoded credentials in automation scripts are a common, preventable misconfiguration that routinely appears in real breaches.

4. **Every connected system is a target.** WKSTN-1327 was not the attacker's primary objective — but it was the bridge to the domain controller. In an organization, every endpoint is potentially a stepping stone. Security cannot be selective.

5. **SIEM is the backbone of enterprise investigation.** This entire multi-machine, 48-hour investigation was conducted entirely within Elastic. No additional forensic tools were required. A well-configured SIEM with comprehensive log ingestion makes the difference between an investigation that reaches a conclusion and one that hits a dead end.

---

## Capstone Comparison: All Four

| Dimension | Tempest | Boogeyman 1 | Boogeyman 2 | Boogeyman 3 |
|-----------|---------|-------------|-------------|-------------|
| Victim | Generic workstation | Juliana — Finance | Maxine Beck — HR | Evan Hutchinson — CEO |
| Attacker patience | Low | Low | Low | **High — waited in dark** |
| Scope | Single machine | Single machine | Single machine | **Multi-machine + domain** |
| Forensic domain | System artifacts | Network forensics | Memory forensics | **SIEM log analysis** |
| Key new tool | Timeline Explorer, Brim | jq, TShark, LNKPARSE | olevba, Volatility3 | Elastic (advanced filtering) |
| Attacker objective | Machine ownership | Financial data theft | Persistent access | **Full domain + ransomware** |
| Lateral movement | None | None | None | ✅ CEO → WKSTN-1327 → DC |
| Exfiltration | C2 binary | DNS tunneling | Not primary | DCSync hash dump |
| Endpoint | Ransomware excluded | Credential theft | Scheduled task | ✅ Ransomware deployed |
| Core insight | LOLBin abuse | DNS as covert channel | Memory as evidence | Attacker patience + pivot chain |

> Boogeyman 3 is the culmination — the most complex, the widest scope, and the highest impact of all four capstones.

---

## Real-World Application

This capstone mirrors the anatomy of a real **ransomware intrusion** — the most common and most damaging type of cyber attack facing organizations today. The full chain documented here — phishing → payload → privilege escalation → credential dumping → lateral movement → domain compromise → ransomware — appears repeatedly in post-incident reports from major ransomware groups.

Key real-world parallels:

- **ISO-based phishing delivery** has been documented in campaigns by multiple ransomware-affiliated threat actors as a response to Microsoft disabling Office macros by default
- **fodhelper UAC bypass** is a documented technique that appears in real attacker toolkits
- **Mimikatz** is one of the most widely observed tools in enterprise breach investigations globally
- **DCSync attacks** are a standard technique for domain-wide credential harvesting before ransomware deployment
- **Credentials in automation scripts** is a recurring finding in real penetration test and incident response reports

Completing this investigation demonstrates the ability to trace a full enterprise intrusion from patient initial access through to ransomware deployment — using only SIEM log data — and produce a documented, evidence-backed timeline of attacker activity.

---

## Next Steps

- [ ] Study DCSync in depth — understand the replication protocol it abuses and how to detect it (EventID 4662)
- [ ] Research ISO-based phishing delivery — understand why it bypasses email gateways and what defenses exist
- [ ] Practice advanced Elastic KQL — complex multi-field queries, timeline correlation across machines
- [ ] Study Pass-the-Hash in depth — NTLM authentication flow and how PtH abuses it
- [ ] Explore Active Directory hardening — tiered admin model, credential guard, LAPS

---

## MITRE ATT&CK Mapping

| Phase | Technique | ID |
|-------|-----------|-----|
| Initial Access | Phishing: Spearphishing Attachment | T1566.001 |
| Initial Access | Phishing: ISO / Virtual Disk Delivery | T1566.001 |
| Execution | User Execution: Malicious File (HTA) | T1204.002 |
| Execution | System Binary Proxy Execution: rundll32 | T1218.011 |
| Execution | System Binary Proxy Execution: mshta (HTA) | T1218.005 |
| Defense Evasion | Abuse Elevation Control: fodhelper UAC Bypass | T1548.002 |
| Defense Evasion | LOLBin: xcopy, rundll32 | T1218 |
| Persistence | Scheduled Task/Job: Scheduled Task (Review) | T1053.005 |
| C2 | Application Layer Protocol: Web (port 80) | T1071.001 |
| Credential Access | OS Credential Dumping: LSASS Memory (Mimikatz) | T1003.001 |
| Credential Access | OS Credential Dumping: DCSync | T1003.006 |
| Credential Access | Credentials in Files (IT_Automation.ps1) | T1552.001 |
| Lateral Movement | Remote Services: Windows Remote Management | T1021.006 |
| Lateral Movement | Use Alternate Authentication: Pass-the-Hash | T1550.002 |
| Impact | Data Encrypted for Impact (Ransomware) | T1486 |

---

## References

- [Mimikatz — GitHub](https://github.com/gentilkiwi/mimikatz)
- [fodhelper UAC Bypass — MITRE ATT&CK](https://attack.mitre.org/techniques/T1548/002/)
- [DCSync Attack — MITRE ATT&CK](https://attack.mitre.org/techniques/T1003/006/)
- [LOLBAS — rundll32](https://lolbas-project.github.io/lolbas/Binaries/Rundll32/)
- [LOLBAS — mshta](https://lolbas-project.github.io/lolbas/Binaries/Mshta/)
- [Pass-the-Hash — MITRE ATT&CK](https://attack.mitre.org/techniques/T1550/002/)
- [Elastic SIEM Documentation](https://www.elastic.co/security)
- [MITRE ATT&CK — Ransomware Impact](https://attack.mitre.org/techniques/T1486/)

---

*Linus Yohanna | Actively exploring the cyber space and building threat intelligence, one layer at a time.*
