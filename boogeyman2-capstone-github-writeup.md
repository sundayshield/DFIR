# Boogeyman 2 — TryHackMe Capstone Write-Up

> **Platform:** TryHackMe · **Category:** DFIR / Memory Forensics / Phishing Analysis · **Type:** Capstone · **Difficulty:** Hard · **Status:** ✅ Completed

---

## Table of Contents

- [Scenario](#scenario)
- [Tools & Artifacts](#tools--artifacts)
- [Phase 1 — Email Analysis](#phase-1--email-analysis)
- [Phase 2 — Malicious Document Analysis](#phase-2--malicious-document-analysis-olevba)
- [Phase 3 — Memory Forensics](#phase-3--memory-forensics-volatility3)
- [Phase 4 — Persistence Mechanism](#phase-4--persistence-mechanism)
- [Full Attack Chain](#full-attack-chain)
- [IOC Summary](#ioc-summary)
- [Challenges](#challenges--how-i-solved-them)
- [Key Learnings](#key-learnings)
- [Capstone Comparison](#capstone-comparison-tempest--boogeyman-1--boogeyman-2)
- [Real-World Application](#real-world-application)
- [Next Steps](#next-steps)
- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [References](#references)

---

## Scenario

**Victim:** Maxine Beck — HR Department  
**Workstation:** WKSTN-2961  
**Incident:** The HR department received a phishing email presenting a fake job application for an open position. The attached resume was malicious. When opened, it triggered a multi-stage payload delivery chain — ultimately installing a persistent backdoor on the victim's workstation.

**Role:** Level 1 Security Analyst — analyze all captured artifacts including the phishing email, malicious document, and a full memory dump to reconstruct the complete attack chain.

> **Analyst note:** This attack demonstrates targeted social engineering. The attacker performed prior reconnaissance to confirm the company had open positions, then crafted a lure precisely designed to trigger action from HR. This is not a spray-and-pray phish — it is deliberate and department-aware.

---

## Tools & Artifacts

| Tool | Purpose |
|------|---------|
| **Evolution Mail** | Email artifact analysis — headers, sender, attachment investigation |
| **olevba** | Static analysis of macro-enabled Office documents |
| **Volatility3** | Memory forensics — process list, network scan, file scan |
| **PowerShell** | MD5 hash generation for malicious document |
| **strings** | String extraction from raw memory dump |
| **VirusTotal** | Hash-based threat intelligence |

**Artifacts provided:**

| Artifact | Description |
|----------|-------------|
| Phishing email | Opened in Evolution Mail for header and attachment analysis |
| `Resume_WesleyTaylor.doc` | Malicious Word document with embedded VBA macro |
| `WKSTN-2961.raw` | Full memory dump of compromised workstation |

---

## Phase 1 — Email Analysis

**Tool:** Evolution Mail

### Key Findings

| Field | Finding |
|-------|---------|
| Pretext | Fake job application for an open company position |
| Sender | External — attacker-controlled address |
| Attachment | `Resume_WesleyTaylor.doc` |
| Delivery method | Direct email to HR department |

### Why This Worked

HR departments are conditioned — and professionally expected — to open attachments from unknown senders. The attacker exploited this by:

1. Identifying through reconnaissance that the company had open positions
2. Crafting a resume attachment that matches what HR routinely handles
3. Targeting the department most likely to open unsolicited documents without suspicion

> A department-aware phishing lure is significantly more convincing than a generic one. The reconnaissance came before the email.

---

## Phase 2 — Malicious Document Analysis (olevba)

**Tool:** olevba  
**Target:** `Resume_WesleyTaylor.doc`

olevba performs **static analysis** of Office documents — extracting and analyzing embedded VBA macros without executing them. This allows an analyst to understand what a document does before it runs.

```bash
olevba Resume_WesleyTaylor.doc
```

### Key Findings from Macro Analysis

| Finding | Detail |
|---------|--------|
| Macro type | Embedded VBA — auto-executes on document open |
| Remote domain contacted | `boogeymanisback[.]xyz` |
| Downloaded file | `update.png` — disguised JavaScript payload |
| Executor | `wscript.exe` (Windows Script Host) |
| Saved as | `update.js` |

### File Hash Verification

```powershell
Get-FileHash -Algorithm MD5 Resume_WesleyTaylor.doc
```

```
MD5: 52c4384a0b9e248b95804352ebec6c5b
```

**VirusTotal result:** 39 / 62 engines flagged as malicious ✅

### Double Extension Evasion

The payload was named `update.png` but executed as JavaScript by `wscript.exe`.

> Windows hides file extensions by default. A file named `update.png` appears to be an image — but its content is JavaScript. When `wscript.exe` processes it, the `.js` logic executes regardless of the filename. This is a low-cost, high-impact evasion technique.

---

## Phase 3 — Memory Forensics (Volatility3)

**Tool:** Volatility3  
**Artifact:** `WKSTN-2961.raw`

Memory forensics captures the **live state** of a system at the time of the dump — running processes, active network connections, and files loaded into memory. This evidence is invisible to standard log files and disappears when the machine is powered off.

---

### Step 1 — Process List

```bash
vol -f WKSTN-2961.raw windows.pslist
```

Reviewed all running processes with their **PID** (Process ID) and **PPID** (Parent Process ID).

**Finding:** `updater.exe` identified in the process list — the final malicious payload running on the system. The PPID relationship confirmed the parent process that spawned it, establishing the full execution chain.

---

### Step 2 — Domain String Search in Memory

```bash
strings WKSTN-2961.raw | grep 'boogeymanisback'
```

Used the attacker domain identified during olevba analysis as a search term against the raw memory dump.

**Finding:** Domain strings confirmed present in memory — evidence of active or recent communication with attacker infrastructure.

---

### Step 3 — Active Network Connections

```bash
vol -f WKSTN-2961.raw windows.netscan
```

Scanned all network connections preserved in memory at time of capture.

**Finding:** Active C2 connections confirmed from the `updater.exe` process to attacker infrastructure. No PCAP file was required — the memory dump preserved sufficient network state for full analysis.

---

### Step 4 — File Path of Malicious Payload

```bash
vol -f WKSTN-2961.raw windows.filescan | grep -i updater.exe
```

**Finding:** Full filesystem path of `updater.exe` on the compromised workstation — confirming the drop location of the payload.

---

### Step 5 — File Path of Malicious Resume

```bash
vol -f WKSTN-2961.raw windows.filescan | grep Resume_WesleyTaylor
```

**Finding:** Full path of the original phishing attachment on the victim's machine — documenting the initial delivery artifact location for the incident report.

---

## Phase 4 — Persistence Mechanism

**Tool:** strings + grep

```bash
strings WKSTN-2961.raw | grep schtasks
```

**Finding:** The attacker created a **scheduled task** on the compromised workstation.

Scheduled tasks survive reboots and session terminations — the malicious binary re-executes automatically on the defined trigger (logon, startup, or timed interval). This confirms the attacker's intent was not a single session but **persistent, recurring access** to the victim's workstation.

---

## Full Attack Chain

```
[Recon]   Attacker identifies company has open HR positions
                    ↓
[Phase 1] Phishing email → Maxine Beck (HR Department)
          Attachment: Resume_WesleyTaylor.doc
          MD5: 52c4384a0b9e248b95804352ebec6c5b | 39/62 VT detections
                    ↓
[Phase 2] Maxine opens document → VBA macro executes automatically
          Macro contacts: boogeymanisback[.]xyz
          Downloads: update.png (JavaScript payload, disguised extension)
          wscript.exe executes update.png as update.js
                    ↓
[Phase 3] updater.exe delivered and executed on WKSTN-2961
          Confirmed via: windows.pslist
          C2 connections confirmed via: windows.netscan
          Domain strings confirmed in memory: strings | grep
          File paths confirmed via: windows.filescan
                    ↓
[Phase 4] Scheduled task created → updater.exe set to auto-execute
          ✅ Persistent access established on WKSTN-2961
```

---

## IOC Summary

| IOC Type | Value |
|----------|-------|
| Victim | Maxine Beck — HR Department |
| Workstation | WKSTN-2961 |
| Phishing pretext | Fake job application / resume |
| Malicious document | `Resume_WesleyTaylor.doc` |
| Document MD5 | `52c4384a0b9e248b95804352ebec6c5b` |
| VirusTotal detections | 39 / 62 |
| Attacker domain | `boogeymanisback[.]xyz` |
| Stage 2 payload | `update.png` → executed as `update.js` |
| Stage 2 executor | `wscript.exe` |
| Final payload | `updater.exe` |
| Persistence method | Scheduled task (`schtasks`) |

---

## Challenges & How I Solved Them

**Challenge 1 — Learning olevba output**

olevba was a new tool. Understanding how to read its output — separating benign macro code from malicious indicators like remote URLs, auto-execution triggers, and shell commands — required deliberate study before the analysis could proceed accurately.

**Resolution:** Worked through the output section by section, focusing on suspicious function calls (`AutoOpen`, `Shell`, `WScript`) and embedded strings. The attacker domain surfaced clearly once the relevant output sections were identified.

---

**Challenge 2 — Filtering Volatility3 output efficiently**

Volatility3 plugins return large, dense output. Knowing which plugins to run and how to narrow results using `grep` — rather than reading thousands of raw entries — took time to develop into a reliable workflow.

**Resolution:** Applied the principle built across Tempest and Boogeyman 1: lead with a known indicator as the grep search term. Using the attacker domain and payload filename as anchors reduced investigation time significantly compared to reading raw output.

---

## Key Learnings

1. **Static analysis before execution — always.** Running `olevba` on a suspicious document before opening it reveals the payload without triggering it. A single command-line check can prevent a full compromise. This applies to any attachment, from any sender.

2. **Attackers research before they phish.** The resume lure worked because the attacker confirmed the company was hiring. Department-aware phishing is significantly more convincing than generic lures. What your organization publishes publicly is part of your attack surface.

3. **Memory forensics reveals what logs cannot.** Running processes, network connections, and in-memory strings are preserved in a memory dump even when no log file captured them. Volatility3 is essential for post-compromise investigation when standard log coverage is incomplete.

4. **File extension disguise is low-cost, high-impact evasion.** Naming `update.js` as `update.png` costs the attacker nothing. Windows hiding file extensions by default amplifies this risk — enabling visible extensions is a simple, high-value defensive configuration change.

5. **Pattern recognition compounds across investigations.** Three capstones in, the attacker playbook — phishing lure, macro execution, payload download, scheduled task persistence — is a recognizable pattern. Experience across multiple investigations builds the mental model that accelerates future triage.

---

## Capstone Comparison: Tempest → Boogeyman 1 → Boogeyman 2

| Dimension | Tempest | Boogeyman 1 | Boogeyman 2 |
|-----------|---------|-------------|-------------|
| Victim | Generic workstation | Juliana — Finance | Maxine Beck — HR |
| Phishing lure | Malicious `.doc` download | Financial-focus resume | Job application resume |
| Key new tools | Timeline Explorer, Brim | jq, TShark, LNKPARSE | olevba, Volatility3 |
| Forensic domain | System artifacts | Network forensics | Memory forensics |
| Attacker objective | Full machine ownership | Financial data theft (KeePass) | Persistent access |
| Persistence method | Windows service | None (exfiltration focus) | Scheduled task |
| Exfiltration | C2 binary | DNS tunneling (hex-encoded) | Not primary objective |
| Core insight | LOLBin abuse | DNS as covert data channel | Memory as evidence source |

> Each capstone introduced a new forensic domain. Together: system → network → memory. The three core pillars of DFIR investigation.

---

## Real-World Application

Resume-based phishing targeting HR departments is a documented, recurring pattern in real threat intelligence reports. Organizations actively hiring are at elevated risk because HR staff are professionally expected to open attachments from unknown senders — making this a reliable, repeatable attack vector.

Memory forensics using Volatility is a standard technique in professional IR engagements. When a system cannot be taken offline for full disk imaging, or when log coverage is incomplete, a memory dump provides a live snapshot — running processes, network connections, loaded files — that disappears the moment the machine is powered off.

The workflow demonstrated here — olevba for static pre-execution analysis, Volatility3 for post-execution memory investigation — mirrors the approach used by professional DFIR analysts in enterprise breach investigations.

---

## Next Steps

- [ ] Practice Volatility3 across additional memory dump scenarios — including Linux memory forensics
- [ ] Study olevba output in depth — understand every suspicious indicator category it flags
- [ ] Research `wscript.exe` abuse patterns — common LOLBin for script payload execution
- [ ] Investigate scheduled task forensics further — registry artifacts and EventID 4698
- [ ] Explore YARA rule writing for detecting macro-embedded documents at scale

---

## MITRE ATT&CK Mapping

| Phase | Technique | ID |
|-------|-----------|-----|
| Initial Access | Phishing: Spearphishing Attachment | T1566.001 |
| Execution | User Execution: Malicious File | T1204.002 |
| Execution | Command and Scripting Interpreter: Visual Basic (VBA macro) | T1059.005 |
| Execution | Command and Scripting Interpreter: JavaScript (wscript.exe) | T1059.007 |
| Defense Evasion | Masquerading: Double File Extension (update.png → .js) | T1036.007 |
| Defense Evasion | System Binary Proxy Execution: wscript.exe | T1216 |
| C2 | Application Layer Protocol | T1071 |
| Persistence | Scheduled Task/Job: Scheduled Task | T1053.005 |

---

## References

- [olevba / oletools — GitHub](https://github.com/decalage2/oletools)
- [Volatility3 Documentation](https://volatility3.readthedocs.io/)
- [LOLBAS — wscript.exe](https://lolbas-project.github.io/lolbas/Binaries/Wscript/)
- [VirusTotal](https://www.virustotal.com)
- [MITRE ATT&CK — Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/)
- [MITRE ATT&CK — Scheduled Task Persistence](https://attack.mitre.org/techniques/T1053/005/)

---

*Linus Yohanna | Actively exploring the cyber space and building threat intelligence, one layer at a time.*
