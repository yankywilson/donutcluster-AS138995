# DonutCluster C2 Protocol Documentation

Two separate TCP channels. Both originate from the same loader process and connect to the same C2 host. The payload channel runs first; the beacon channel opens immediately after the payload channel closes.

---

## Channel 1 — TCP/8853 — Payload Delivery

### Handshake (client → server)

```
48 58 68 00 00 00 00 00 00 00 0c b0 00
```

| Bytes | Value | Meaning |
|---|---|---|
| 0–2 | `48 58 68` | Magic: "HXh" (ASCII) |
| 3–7 | `00 00 00 00 00` | Reserved / padding |
| 8–12 | `0c b0 00 00` | Length field (0x0CB000 = 831,488 bytes = exact PE size) |

Total handshake: 13 bytes.

### Server response frame (server → client)

```
00 00 00 00 00 0c b0 00                   ← 8-byte header
e9 1e d1 b6 60 2b 55 33 58 b2 97 f5      ← SHA-256 of payload
c4 6f 99 c6 27 d2 9f 07 1a ba f3 28
0c 2f 7a 32 db ca b7 78
[PE bytes follow — 831,488 bytes total]
```

| Bytes | Meaning |
|---|---|
| 0–7 | Status (0x00 = OK) + length echo (0x0CB000) |
| 8–39 | SHA-256 of the following PE payload — integrity verification |
| 40–end | Raw PE second-stage (MZ header at byte 40) |

### Client close frame (client → server)

```
00 00 00 00 00 00 00 0c b0 00
```

10-byte symmetric echo of the length, confirming full payload receipt.

### PCAP reference (260512-czhztshw6j-behavioral1.pcapng)

| Frame | Direction | What |
|---|---|---|
| #52 | C→S | TCP SYN — stream opens |
| #55 | C→S | HXh handshake (13 bytes) |
| #56 | S→C | 40-byte framing header (status + SHA-256) |
| #57 | S→C | First PE chunk — MZ header begins |
| #57–#993 | S→C | Remaining 627 packets streaming the 831,488-byte PE |
| #1008 | C→S | Close frame (length echo) |
| #1012 | S→C | Connection close |

---

## Channel 2 — TCP/7070 — Steganographic Beacon

### Overview

Appears to be junk debug traffic (`test_key_123` repeated 707+ times across 9.6 KB). It is not. At fixed offsets within the carrier, bytes are XOR'd against the corresponding character of `test_key_123`. The XOR-differential is the actual payload — a structured host-survey beacon.

### Frame structure

Each beacon record starts with a 4-byte magic header:

| Magic | Hex | Meaning |
|---|---|---|
| Primary | `87 10 80 aa` | Initial beacon / primary record |
| Variant | `7e 02 80 aa` | Retry / alternate framing |

Following the magic: a 12-byte sub-header `tesd_key^123` (note typo: `t` → `d` at position 3, `_` → `^` at position 8). This is the operator's version field — two distinct builds of the beacon client touched this server.

### Stego algorithm

```
carrier_byte XOR test_key_123[offset % 12] = payload_byte
```

Payload bytes are embedded at fixed offsets within the carrier. Field separators are control bytes (`\x01`, `\x0a`, `\xff`).

### Decoded beacon (Record 0, Frame #1016)

| Field | Decoded value | Source |
|---|---|---|
| Version/cmd flags | `\x10 \x01` | Header bytes 0–1 |
| Foreground window | `Program Manager` | Win32 GetForegroundWindow |
| Desktop names | `default default` | Session enumeration |
| Monitor count | `2 d` | Display info |
| Username | `Admin` | Matches Triage VM |
| Beacon timestamp | `2026-05-12 03:30:56` | Local clock |
| Injected process | `C:\Windows\System32\UserAccountBroker.exe` | Matches Triage process tree |
| PID | `:644` | Matches Triage memory dump label |
| Campaign GUID | `47EAD770-C434-44E6-9C43-D4F2BA853E4C` | Operator-defined, hardcoded |
| Operator fingerprint | `FP3-551D614579246CEF535C64FD346ACDBC` | Custom scheme — FP3- prefix |

Both the campaign GUID and FP3 fingerprint returned zero public results at investigation date.

### PCAP reference (260512-czhztshw6j-behavioral1.pcapng)

| Frame | Direction | What |
|---|---|---|
| #1010 | C→S | TCP SYN — stream opens (T+9.740s after loader start) |
| #1016 | C→S | Primary magic `87 10 80 aa` + beacon Record 0 (1,460 bytes) |
| #1021 | C→S | Beacon Record 1 (duplicate) |
| #1050 | C→S | 227-byte corruption-test packet — obfuscated payload |
| #1229 | C→S | Variant magic `7e 02 80 aa` + `fesd_key^123` header |
| #1457 | S→C | Server ACK: `00` |
| #2151 | C→S | Retry — variant magic again |

### Timing

The beacon channel opens 9.740 seconds after the loader starts. The payload channel closes first; the beacon opens immediately after — same process, same C2 IP, no DNS lookup between them. This is hardcoded sequential behavior.

---

## Detection notes

Both channels are port-agnostic — the operator can move ports without changing protocol. Detection should key on the protocol magic, not the port number. See `suricata/donutcluster.rules` for deployment-ready rules.
