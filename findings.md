# DonutCluster — Technical Findings

All findings are first-hand. Evidence basis is stated per finding. Where a claim is inferred rather than directly observed, it is flagged.

---

## Finding 1 — Dual-channel custom C2 protocol

**Evidence:** Directly observed (PCAP A, stream index 3 and 4)

The loader uses two separate TCP channels with distinct protocols:

**Channel 1 — TCP/8853 (payload delivery):** A 13-byte HXh handshake (`48 58 68` magic + length field) triggers the server to stream a PE second-stage. The server prepends a 40-byte framing header: 8-byte status+length prefix followed by the SHA-256 of the payload as a 32-byte integrity check before the PE bytes. The client closes with a 10-byte length-echo confirming full receipt.

**Channel 2 — TCP/7070 (steganographic beacon):** Opens 9.740 seconds after the payload channel closes. Appears to be junk debug traffic (`test_key_123` repeating across 9.6 KB). Is not. Carries structured host-survey data encoded by XOR against the carrier string at fixed offsets.

Neither channel matches any documented malware family protocol.

---

## Finding 2 — Steganographic beacon decoded

**Evidence:** Directly observed (PCAP A frame #1016, XOR decode)

The TCP/7070 stego channel encodes a host-survey beacon in frames starting with magic `87 10 80 aa` (primary) or `7e 02 80 aa` (variant). XOR decoding against `test_key_123[offset % 12]` recovers the following fields from Beacon Record 0 (Frame #1016):

| Field | Value |
|---|---|
| Username | Admin |
| Foreground window | Program Manager |
| Desktop | default default |
| Timestamp | 2026-05-12 03:30:56 |
| Injected process | C:\Windows\System32\UserAccountBroker.exe |
| PID | 644 |
| Campaign GUID | 47EAD770-C434-44E6-9C43-D4F2BA853E4C |
| Operator fingerprint | FP3-551D614579246CEF535C64FD346ACDBC |

The two magic variants (`87 10 80 aa` and `7e 02 80 aa`) appear in the same TCP session — not separate connections. The operator tested two beacon-client builds against the same server, with different magic and different sub-headers (`tesd_key^123` vs `fesd_key^123`).

Both the campaign GUID and FP3 fingerprint returned zero public results at investigation date.

---

## Finding 3 — Second-stage payload recovered from PCAP

**Evidence:** Directly observed (TCP stream reassembly, SHA-256 verification)

The server-to-client stream on TCP/8853 (frames #57–#993) was reassembled by stripping the 40-byte framing header from the server stream. The resulting 831,488-byte PE matched the SHA-256 provided in the framing header: `e91ed1b6602b553358b297f5c46f99c627d29f071abaf3280c2f7a32dbcab778`. Never written to disk — delivered in-memory by the loader.

**Second-stage characteristics:**
- PE32+ x86-64 DLL
- Build timestamp: 2026-03-31 18:33:25 UTC (six weeks before detonation — fresh build)
- Imphash: `a105f15fef55eba31d06b2dd729fef44` (zero public matches)
- Packer: custom — Wikipedia-derived natural-language text fragments as padding to defeat entropy heuristics
- Export: `?CLIENT64@@YA_KXZ` (C++ mangled, `unsigned __int64 CLIENT64(void)`)

**AV enumeration target list** (wide strings in second-stage):

| Vendor | Region | Process names |
|---|---|---|
| Qihoo 360 | China | 360Safe.exe, 360Tray.exe, 360rps.exe, 360sd.exe, QaxProcessManager.exe |
| Tencent QQ PC Manager | China | QQPCTray.exe, QQPCRt.exe, QQPCMgr.exe, TenSafe.exe |
| Kingsoft | China | kxetray.exe |
| Huorong | China | HipsTray.exe |
| AhnLab V3 | Korea | AYAgent.aye, AYPop.aye, v3lite4.exe, v3lite4exp.exe |
| Microsoft Defender | Global | MsMpEng.exe, NisSrv.exe, MRT.exe, WdNisSvc.exe, MpCmdRun.exe |
| Kaspersky | Russia | avp.exe, kav.exe, kis.exe |

Messenger checks: `wechat.exe`, `Telegram.exe`, `whatsapp.exe`

---

## Finding 4 — Ransomware staging confirmed (L2 variant)

**Evidence:** Directly observed (PCAP B, Triage behavioral report)

The L2 variant (ev2f79.exe) performed pre-encryption shadow-copy deletion staging via vssvc.exe privilege escalation:

- Acquired: SeBackupPrivilege, SeRestorePrivilege, SeTakeOwnershipPrivilege, SeShutdownPrivilege, SeManageVolumePrivilege (60+ token adjustments)
- Dropped: `C:\ProgramData\ntrin.er` and `vss_tmp.txt` in the VSS profile path
- Triage tagged: `ransomware, impact`
- No C2 beacon fired in this sandbox run

---

## Finding 5 — Commercial feed misclassification

**Evidence:** Directly observed (Hunt.io export.json, 500 records)

Hunt.io labeled all port-8853 cluster hosts as "Chalubo RAT." Chalubo is a Linux SSH brute-force DDoS botnet. The hosts serve a Windows shellcode loader used in ransomware pre-encryption chains. This is a category-level error caused by a port-8853 signature matching a different protocol.

**Synthetic timestamp:** All six Chalubo-labeled hosts carried identical first-seen timestamp `2026-04-29T02:08:10` — proven to be a pipeline batch-ingest date rather than individual observation dates. No two independently-observed hosts would carry the same timestamp down to the second.

The six affected IPs: 104.233.166.194, 217.147.172.205, 217.147.172.216, 217.147.172.218, 91.208.162.187, 91.208.206.190 (all on port 8853).

---

## Finding 6 — 10-host operator cluster via RDP cert pivot

**Evidence:** Directly observed (Censys host data, Hunt.io malware table)

The operator exposed RDP on every cluster host using self-signed certificates with default Windows hostnames. Censys indexed these certs. Pivoting on cert SHA-256 fingerprints linked 10 hosts across 4 operator-machine identities:

| Identity | Cert CN | Hosts | Significance |
|---|---|---|---|
| Sub-cluster A | DESKTOP-0Q92AP7 | .33, .34 | Same cert = same Windows admin machine for both C2s |
| Sub-cluster B | ECS4589 | .150, .163, 161.248.14.247 | Same cert = same Alibaba Cloud VM image deployed 3x |
| Sub-cluster C | WIN-B6RRB4COC7N | .10 | Oldest machine, cert from 2025-12-17 (campaign origin) |
| Sub-cluster D | ECS6382 | .177 | Newest machine, cert from 2026-05-07 (5 days before detonation) |

ECS#### naming is Alibaba Cloud ECS default hostname format — a PRC operator tooling indicator.

---

## Finding 7 — Campaign timeline from cert evidence

**Evidence:** Directly observed (Censys cert creation timestamps)

| Date | Event |
|---|---|
| 2025-12-17 | WIN-B6RRB4COC7N cert created — earliest cluster machine, campaign origin |
| 2026-04-11 | ECS4589 cert created — Sub-cluster B deployment begins |
| 2026-04-15/16 | Hunt.io first observes activity on .37 and .163 |
| 2026-04-22 | Hunt.io first observes .33 and .34 on TCP/8853 — campaign active |
| 2026-05-07 | ECS6382 cert created — newest deployment |
| 2026-05-12 | Triage detonation — loader fetches second-stage from .33 |

Campaign duration at time of discovery: approximately 5 months.

---

## Finding 8 — Attribution assessment (ICD-203)

**Confidence:** Moderate. 4-axis convergence.

**Assessment:** Likely a Chinese-speaking financially-motivated operator. Not assessed to be state-affiliated — Chinese AV inclusion contradicts PRC state-aligned TTPs; consistent with a financially-motivated ransomware affiliate.

**Converging axes:**
1. Hosting on AS138995 Antbox Networks (HK shell company, China-tied)
2. RDP cert generation timestamps UTC 15:30–18:30 = UTC+8 evening hours
3. Second-stage targets Chinese/Korean AV stacks (360, Tencent QQ, Kingsoft, Huorong, AhnLab)
4. Alibaba Cloud default ECS hostnames on two cluster machines

**Adjacent infrastructure corroboration:** 161.248.14.125 and .135 on the same ASN AS4907 hosted Setcode RAT and Vshell C2 — both Chinese-developed open-source frameworks — during the same period.
