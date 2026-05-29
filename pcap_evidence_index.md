# PCAP Evidence Index

Two Triage behavioral captures. All frame numbers are Wireshark display numbers from the named PCAP file.

---

## PCAP A — 260512-czhztshw6j-behavioral1.pcapng

**Sample:** ev2c34.exe (Loader L1)  
**Platform:** Windows 10 x64  
**Total packets:** 2,152  
**C2 traffic:** 990 packets to 43.248.172.33  
**Triage URL:** https://tria.ge/260512-czhztshw6j

### TCP/8853 — Payload delivery channel (Stream index 3)

| Frame | Direction | Length | What |
|---|---|---|---|
| #52 | C→S | — | TCP SYN — stream opens. Source port :49923 |
| #55 | C→S | 13 bytes | **HXh handshake** — `48 58 68 00 00 00 00 00 00 00 0c b0 00` |
| #56 | S→C | 40 bytes | **Framing header** — `00 00 00 00 00 0c b0 00` (8 bytes) + SHA-256 of PE (32 bytes) |
| #57 | S→C | 1,330 bytes | First PE chunk — MZ header `4d 5a 90 00` at byte 0 |
| #57–#993 | S→C | 1,330 bytes each | Remaining 627 packets streaming 831,488-byte PE |
| #993 | S→C | 1,166 bytes | Final PE chunk |
| #1008 | C→S | 10 bytes | Close frame — `00 00 00 00 00 00 00 0c b0 00` (length echo) |
| #1012 | S→C | — | Connection close |

**Wireshark filter for this stream:** `tcp.stream eq 3`  
**PE extraction:** Bytes 40–end of the server stream. SHA-256: `e91ed1b6602b553358b297f5c46f99c627d29f071abaf3280c2f7a32dbcab778`

### TCP/7070 — Steganographic beacon channel (Stream index 4)

| Frame | Direction | Length | What |
|---|---|---|---|
| #1010 | C→S | — | TCP SYN — stream opens (T+9.740s from process start). Source port :49950 |
| #1016 | C→S | 1,460 bytes | **Primary magic `87 10 80 aa`** + `tesd_key^123` + `test_key_123` × N — **Beacon Record 0** |
| #1018 | C→S | 1,460 bytes | test_key_123 continuation |
| #1020 | C→S | 1,176 bytes | test_key_123 continuation |
| #1021 | C→S | 1,336 bytes | Primary magic again — Beacon Record 1 (duplicate) |
| #1034–#1035 | C→S | 1,336 bytes each | test_key_123 continuation |
| #1050 | C→S | 227 bytes | **Corruption-test packet** — obfuscated payload, XOR-shifted test strings |
| #1229 | C→S | 642 bytes | **Variant magic `7e 02 80 aa`** + `fesd_key^123` — different magic in same session |
| #1457 | S→C | 1 byte | Server ACK: `00` |
| #1968 | C→S | 1 byte | Keepalive: `00` |
| #2151 | C→S | 642 bytes | Duplicate of #1229 — retry attempt |

**Wireshark filter for this stream:** `tcp.stream eq 4`

**Stego decode:** XOR carrier bytes against `test_key_123[offset % 12]`. Decoded Record 0 yields: username `Admin`, timestamp `2026-05-12 03:30:56`, injected process `C:\Windows\System32\UserAccountBroker.exe:644`, campaign GUID `47EAD770-C434-44E6-9C43-D4F2BA853E4C`, operator fingerprint `FP3-551D614579246CEF535C64FD346ACDBC`.

---

## PCAP B — 260512-cxy82adw6s-behavioral3.pcapng

**Sample:** ev2f79.exe (Loader L2)  
**Platform:** Windows 10 x64  
**Total packets:** 1,183  
**C2 traffic:** Zero. No connections to 43.248.172.33.  
**Triage URL:** https://tria.ge/260512-cxy82adw6s

### Behavioral evidence — VSS staging

| Observable | Detail |
|---|---|
| Dropped file | `C:\ProgramData\ntrin.er` — SHA-256 `0250643a...` |
| VSS artifact | `vss_tmp.txt` in `C:\Windows\System32\config\systemprofile\AppData\Local\` |
| Privilege chain | 60+ `vssvc.exe` token adjustments: SeBackupPrivilege, SeRestorePrivilege, SeTakeOwnershipPrivilege, SeShutdownPrivilege, SeManageVolumePrivilege |
| Triage tags | `ransomware, impact` |

This PCAP is the ransomware-staging evidence. The L2 variant prepared the system for shadow-copy deletion — the standard pre-encryption step — but the C2 beacon did not fire in this sandbox run. Either the C2 was non-responsive, sandbox egress was blocked, or this variant uses a different C2 not yet identified.

---

## Two PCAPs, one package

PCAP A demonstrates the novel C2 protocol and enables payload extraction. PCAP B demonstrates the ransomware-staging behavior. Together they show the complete loader-to-ransomware-precursor chain from two different execution paths of the same loader package.
