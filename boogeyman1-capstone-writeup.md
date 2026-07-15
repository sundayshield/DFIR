# Boogeyman 1 — TryHackMe Capstone Write-Up

> **Platform:** TryHackMe · **Category:** DFIR / Phishing Investigation / Data Exfiltration · **Type:** Capstone · **Difficulty:** Hard · **Status:** ✅ Completed

---

## Table of Contents

- [Scenario](#scenario)
- [Tools & Artifacts](#tools--artifacts)
- [Phase 1 — Email Analysis](#phase-1--email-analysis)
- [Phase 2 — LNK File Forensics](#phase-2--lnk-file-forensics)
- [Phase 3 — PowerShell Log Analysis](#phase-3--powershell-log-analysis-jq)
- [Phase 4 — Network Traffic Analysis](#phase-4--network-traffic-analysis)
- [Phase 5 — Data Exfiltration & KeePass Recovery](#phase-5--data-exfiltration--keepass-recovery)
- [Full Attack Chain](#full-attack-chain)
- [IOC Summary](#ioc-summary)
- [Challenges](#challenges--how-i-solved-them)
- [Key Learnings](#key-learnings)
- [Tempest vs Boogeyman 1](#tempest-vs-boogeyman-1--capstone-comparison)
- [Real-World Application](#real-world-application)
- [Next Steps](#next-steps)
- [References](#references)

---

## Scenario

**Victim:** Juliana — Finance Department  
**Incident:** Juliana received a phishing email containing a malicious attachment. The attacker used the attachment to gain initial access, enumerate the system, harvest credentials, and exfiltrate sensitive financial data — including a KeePass database containing credit card information.

**Role:** Incident Responder — analyze all captured artifacts to reconstruct the full attack chain from initial phishing delivery to data exfiltration.

---

## Tools & Artifacts

| Tool | Purpose |
|------|---------|
| **Thunderbird** | Email artifact analysis — headers, attachments, sender investigation |
| **LNKPARSE** | Forensic parsing of `.lnk` (Windows shortcut) binary files |
| **Wireshark** | Network traffic analysis — HTTP stream inspection, C2 identification |
| **TShark** | CLI-based PCAP analysis — DNS query extraction and string assembly |
| **jq** | JSON parsing — PowerShell log (`powershell.json`) investigation |
| **CyberChef** | Decoding — decimal-to-text and hex-to-file conversion |
| **VirusTotal** | Hash-based threat intelligence |

**Artifacts provided:**

- Phishing email file (opened in Thunderbird)
- ZIP attachment (containing `.lnk` file)
- `powershell.json` — PowerShell script block logs
- `capture.pcapng` — network traffic capture

---

## Phase 1 — Email Analysis

**Tool:** Thunderbird

The investigation began with the phishing email received by Juliana.

### Key Findings from Email Header Analysis

| Field | Finding |
|-------|---------|
| Sender address | Spoofed/suspicious — not a legitimate organizational domain |
| Recipient | Juliana — Finance Department |
| Delivery method | Third-party mail service used to send the email |
| Attachment | ZIP file containing the malicious payload |

### Attachment Analysis

The email carried a **ZIP archive**. Inside the ZIP:

- A password was provided by the attacker to unlock the archive — a deliberate social engineering technique to bypass email gateway scanning (password-protected ZIPs cannot be scanned by most email security tools)
- Inside the ZIP: a **`.lnk` file** — a Windows shortcut binary disguised as a legitimate document

> **Analyst note:** Password-protected ZIP attachments are a well-documented phishing evasion technique. The password is included in the email body to appear helpful while preventing automated sandbox detonation of the payload.

---

## Phase 2 — LNK File Forensics

**Tool:** LNKPARSE

Windows `.lnk` (shortcut) files can contain embedded command-line arguments that execute malicious code when clicked — appearing to the victim as a normal file.

```bash
lnkparse <filename>.lnk
```

### Finding

Parsing the `.lnk` file revealed **embedded command-line arguments** — the attacker had hidden a malicious execution command inside what appeared to be a shortcut file. When Juliana opened it, the hidden command executed silently.

> **Why LNK files?** They are native Windows file types — trusted by the OS, rendered with familiar icons, and not blocked by default security policies. Attackers use them to smuggle execution commands past user suspicion and endpoint controls.

---

## Phase 3 — PowerShell Log Analysis (jq)

**Tool:** jq (command-line JSON processor)  
**Artifact:** `powershell.json` — PowerShell ScriptBlock logs captured from the compromised machine

PowerShell logs record every script block executed on the system. The `powershell.json` artifact contained the full record of attacker commands run post-execution.

### Step 1 — Initial Inspection

```bash
cat powershell.json | jq
```

Output revealed the key field: `ScriptBlockText` — the actual PowerShell commands executed by the attacker.

### Step 2 — Extract All Script Block Content

```bash
cat powershell.json | jq '{ScriptBlockText}'
```

### Step 3 — Targeted Search for Specific Artifacts

```bash
# Locate the file accessed by the attacker
cat powershell.json | jq '{ScriptBlockText}' | grep sq3.exe
```

### Key Findings from PowerShell Logs

| Finding | Detail |
|---------|--------|
| C2 domain | `can.bpakcaging[.]xyz` |
| File hosting domain | `files.bpakcaging[.]xyz` |
| Enumeration tool downloaded | **Seatbelt** — a post-exploitation enumeration tool |
| File access tool | `sq3.exe` — SQLite database accessor |
| Application targeted | **Microsoft Sticky Notes** (stores data in SQLite format) |
| Exfiltration target | `protected_data.kdbx` — a **KeePass** password database |
| Exfiltration method | `nslookup` — DNS-based data exfiltration |

> **Seatbelt** is a well-known post-exploitation enumeration tool used by red teamers and attackers to collect system information: installed software, credentials, security configurations, and more.

> **DNS exfiltration via nslookup** works by encoding stolen data into DNS query hostnames and sending them to an attacker-controlled DNS server. Because DNS traffic is rarely blocked or deeply inspected, it is a reliable covert exfiltration channel.

---

## Phase 4 — Network Traffic Analysis

**Tools:** Wireshark → TShark  
**Artifact:** `capture.pcapng`

### Step 1 — Filter by Attacker IP

Using the IP identified from `powershell.json`:

```
Wireshark filter: http && ip.addr == 167.71.211.113
```

### Step 2 — HTTP Stream Inspection

Following the HTTP stream revealed:

| Finding | Detail |
|---------|--------|
| File hosting software | **Python** (SimpleHTTPServer — lightweight attacker-controlled file server) |
| C2 communication method | HTTP **POST** requests |
| Exfiltration protocol | **DNS** |

### Step 3 — Locate Exfiltration Password

```
Wireshark filter: http.request.method == POST
```

Scanning POST requests revealed the password for the exfiltration file — **encoded in decimal**. Decoded using CyberChef (Decimal → Text).

### Step 4 — DNS Exfiltration Traffic Analysis

Filtered DNS traffic directed to the attacker's infrastructure:

```
Wireshark filter: dns && ip.dst == 167.71.211.113
```

The stolen data was split across multiple DNS queries — each query containing a fragment of the encoded data. To reassemble:

**Step 4a — Extract and assemble DNS query strings using TShark:**

```bash
tshark -r capture.pcapng -n -T fields -e dns.qry.name \
  | grep "bpakcaging.xyz" \
  | cut -f 1 -d "." \
  | uniq -c
```

**Step 4b — Save assembled strings to file:**

```bash
tshark -r capture.pcapng -n -T fields -e dns.qry.name \
  | grep "bpakcaging.xyz" \
  | cut -f 1 -d "." \
  | uniq -c > sensitive_file.txt
```

**Step 4c — Remove newlines to concatenate all fragments:**

```bash
cat sensitive_file.txt | tr -d '\n' > file
```

---

## Phase 5 — Data Exfiltration & KeePass Recovery

With all DNS fragments assembled into a single string, the encoding method was identified as **hexadecimal**.

### Step 1 — Decode Hex to Binary (CyberChef)

- Input: full concatenated hex string
- Operation: Hex → File
- Output saved with `.kdbx` extension

### Step 2 — Open the KeePass Database

```
File: protected_data.kdbx
Password: [recovered from POST request decimal decode — Phase 4 Step 3]
```

### Step 3 — Finding

The KeePass database opened successfully. Inside: **Juliana's credit card number** — the attacker's final objective, confirming this was a financially motivated intrusion targeting the Finance department.

---

## Full Attack Chain

```
[Phase 1] Phishing email delivered to Juliana (Finance)
          ↓ Third-party mail service used for delivery
          ↓ Password-protected ZIP attached — bypasses email scanning
                    ↓
[Phase 2] ZIP extracted with attacker-provided password
          ↓ .lnk file opened by Juliana
          ↓ Hidden command-line arguments execute silently
                    ↓
[Phase 3] PowerShell executes attacker commands
          ↓ Seatbelt downloaded → system enumeration
          ↓ sq3.exe downloaded → Microsoft Sticky Notes DB accessed
          ↓ protected_data.kdbx identified and targeted
          ↓ nslookup used for DNS-based exfiltration
                    ↓
[Phase 4] C2 communication via HTTP POST → 167.71.211.113
          ↓ File hosting: files.bpakcaging[.]xyz (Python server)
          ↓ C2 channel: can.bpakcaging[.]xyz
          ↓ KeePass database exfiltrated via DNS queries (hex-encoded)
                    ↓
[Phase 5] DNS fragments reassembled → hex decoded → .kdbx recovered
          ↓ KeePass opened with recovered password
          ✅ Credit card data confirmed exfiltrated
```

---

## IOC Summary

| IOC Type | Value |
|----------|-------|
| Victim | Juliana — Finance Department |
| Delivery method | Phishing email via third-party mail service |
| Attachment | Password-protected ZIP → `.lnk` file |
| C2 domain | `can.bpakcaging[.]xyz` |
| File hosting domain | `files.bpakcaging[.]xyz` |
| Attacker IP | `167.71.211.113` |
| Enumeration tool | Seatbelt |
| File access tool | `sq3.exe` (SQLite accessor) |
| Target application | Microsoft Sticky Notes |
| Exfiltrated file | `protected_data.kdbx` (KeePass database) |
| Exfiltration method | DNS tunneling via `nslookup` |
| Exfiltration encoding | Hexadecimal |
| File hosting software | Python SimpleHTTPServer |
| C2 protocol | HTTP POST |

---

## Challenges & How I Solved Them

**Challenge 1 — Learning jq syntax**

`jq` was a new tool. Understanding how to navigate the JSON structure and build targeted filters to extract `ScriptBlockText` efficiently took significant time.

**Resolution:** Started with a broad `jq` dump to understand the structure, then narrowed to the specific field. Used `grep` to further filter for specific artifacts (e.g. `sq3.exe`). Learning the tool's logic before trying to use it for the investigation was the key shift.

---

**Challenge 2 — Assembling DNS fragments into a KeePass file**

Reconstructing the exfiltrated KeePass database from fragmented DNS queries was the most technically demanding part of the investigation. Understanding that the data was split, encoded in hex, and needed to be concatenated before decoding was not immediately obvious.

**Resolution:** Used TShark to extract and count DNS query name fragments, removed newlines with `tr -d '\n'` to form the complete string, then decoded from hex via CyberChef. Required patience and willingness to consult available references to understand the reconstruction process.

---

## Key Learnings

1. **Patience is an analyst skill.** When a tool or technique is unfamiliar, rushing produces wrong conclusions. Slowing down — understanding the tool's logic before applying it — produces accurate results.

2. **You don't need to know everything. You need to know what the problem requires.** `jq`, `tshark`, LNKPARSE — none of these need to be memorized in full. Understanding *what each tool is for* and *how to apply it to the specific artifact* is what matters.

3. **DNS is not just for name resolution — it's a data channel.** DNS-based exfiltration works precisely because DNS traffic is trusted, rarely inspected deeply, and almost never blocked. Recognizing encoded data in DNS queries is a critical detection skill.

4. **Password-protected ZIPs are a deliberate evasion technique, not a security feature.** When an attacker provides the password in the email, the protection isn't for the victim — it's to prevent email gateways from scanning the payload.

5. **Every tool in the chain serves a purpose.** The attacker used: `.lnk` for execution, Seatbelt for enumeration, `sq3.exe` for data access, `nslookup` for exfiltration. Understanding *why* each tool was chosen reveals the attacker's intent and capability level.

---

## Tempest vs Boogeyman 1 — Capstone Comparison

| Dimension | Tempest | Boogeyman 1 |
|-----------|---------|-------------|
| Primary focus | Full kill chain reconstruction | Phishing → exfiltration chain |
| New tools introduced | Timeline Explorer, EvtxECmd, Brim | jq, TShark, LNKPARSE |
| Key challenge | Multi-phase artifact correlation | DNS fragment reconstruction |
| Attacker objective | Full machine ownership + persistence | Financial data exfiltration |
| Exfiltration method | Service-based persistence | DNS tunneling (covert channel) |
| Skill tested | IR breadth — many artifact types | IR depth — covert channel analysis |

> Tempest tested how wide an incident responder can look. Boogeyman 1 tested how deep.

---

## Real-World Application

Phishing remains the most common initial access vector in real-world breaches. The techniques documented in this capstone — password-protected ZIP attachments, `.lnk` file abuse, DNS-based exfiltration — appear consistently in threat intelligence reports from groups targeting financial institutions.

DNS exfiltration in particular is used by advanced threat actors because it bypasses perimeter controls that focus on HTTP/HTTPS traffic. Detecting it requires analysts who know how to filter DNS traffic by destination, extract query name fields, and recognize encoded data patterns — exactly the skills built in this investigation.

The ability to reconstruct a KeePass database from fragmented DNS queries and recover its contents demonstrates end-to-end forensic thinking: from network artifact to actionable finding.

---

## Next Steps

- [ ] Study DNS exfiltration detection at the network level — what does it look like in SIEM rules?
- [ ] Research Seatbelt in depth — understand every enumeration module it runs and what defenders can detect
- [ ] Practice `jq` filtering on complex JSON log files for speed and precision
- [ ] Explore KeePass security — understand why `.kdbx` files are high-value attacker targets
- [ ] Map full attack chain to MITRE ATT&CK (see below)

---

## MITRE ATT&CK Mapping

| Phase | Technique | ID |
|-------|-----------|-----|
| Initial Access | Phishing: Spearphishing Attachment | T1566.001 |
| Defense Evasion | Archive Collected Data: Password-Protected ZIP | T1560.001 |
| Execution | User Execution: Malicious File (.lnk) | T1204.002 |
| Execution | Command and Scripting Interpreter: PowerShell | T1059.001 |
| Discovery | System Information Discovery (Seatbelt) | T1082 |
| Collection | Data from Local System (Sticky Notes / sq3.exe) | T1005 |
| Collection | Credentials from Password Stores (KeePass) | T1555 |
| C2 | Application Layer Protocol: Web Protocols (HTTP POST) | T1071.001 |
| Exfiltration | Exfiltration Over Alternative Protocol: DNS | T1048.003 |
| Exfiltration | Data Encoding: Non-Standard Encoding (Hex) | T1132.002 |

---

## References

- [LNKPARSE — GitHub](https://github.com/silascutler/LnkParse)
- [Seatbelt — GitHub](https://github.com/GhostPack/Seatbelt)
- [CyberChef](https://gchq.github.io/CyberChef/)
- [TShark Documentation](https://www.wireshark.org/docs/man-pages/tshark.html)
- [jq Documentation](https://jqlang.github.io/jq/)
- [MITRE ATT&CK — Exfiltration Over DNS](https://attack.mitre.org/techniques/T1048/003/)
- [KeePass — Password Manager](https://keepass.info/)

---

*Linus Yohanna | Actively exploring the cyber space and building threat intelligence, one layer at a time.*
