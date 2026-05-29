# DonutCluster IOCs

All indicators verified first-hand. Zero public coverage on all sample hashes at time of investigation (2026-05-12).

---

## File hashes

| SHA-256 | MD5 | Filename | Role |
|---|---|---|---|
| `d23caefe20f1437445e4289ea3d1be8fc0cd1f663b58b8e021cc69030c3e9109` | — | ev2c34.exe | Loader L1 — beacons to C2 |
| `7faa409c8963491ce4bff9f6aa6eb8f3cde62d68583417087a13d1746b4de04b` | — | ev2f79.exe | Loader L2 — VSS staging variant |
| `e91ed1b6602b553358b297f5c46f99c627d29f071abaf3280c2f7a32dbcab778` | — | (in-memory) | Second-stage PE recovered from PCAP |
| `0250643af857245804b1836a240104cd8122c995d1e63f45c6ab6cb4d1065532` | — | ntrin.er | Dropper artifact (encoded payload/config) |
| `4c943abe26d3c3349c86f8b0da4f88bc3f11b8e76c2e1060e313f6d8258ba8f1` | — | ap.asin | Helper artifact written by L1 |

---

## Network — C2 IPs

| IP | Port | Role | First seen | Last seen |
|---|---|---|---|---|
| 43.248.172.33 | 8853/tcp | Primary C2 — payload delivery | 2026-04-22 | 2026-05-12 |
| 43.248.172.33 | 7070/tcp | Primary C2 — stego beacon | 2026-04-22 | 2026-05-12 |
| 43.248.172.34 | 8853/tcp | Sibling C2 | 2026-04-22 | 2026-04-22 |
| 43.248.172.37 | 9091/tcp | Cluster member | 2026-04-15 | — |
| 43.248.172.150 | 42371/tcp | Cluster member (RDP) | 2026-04-11 | — |
| 43.248.172.163 | 4443/tcp | Cluster member | 2026-04-16 | — |
| 43.248.172.177 | 3389/tcp | Cluster member (newest) | 2026-05-07 | — |
| 43.248.172.10 | 56514/tcp | Cluster member (oldest) | 2025-12-17 | — |
| 43.248.172.7 | 64951/tcp | Cluster member | — | — |
| 43.248.172.167 | 3389/tcp | Cluster member | — | — |
| 43.248.172.169 | 3389/tcp | Cluster member | — | — |
| 161.248.14.247 | 42371/tcp | Cross-prefix cluster member | 2026-04-16 | — |

---

## Network — RDP certificates

| Cert SHA-256 | Cert SHA-1 | Subject CN | Hosts | SPKI SHA-256 |
|---|---|---|---|---|
| `e48e6796547ce9fecc709f022426166376b7c43a1fe3329c7176c9b3d9bfd951` | `2b1242c27ee0397d0cebcd47d0d723f2f0bb5985` | DESKTOP-0Q92AP7 | .33, .34 | `aecc86e815945559dd687207f83331c6223877d127f8058d77bcc3dcded9d905` |
| `f932a11512a6c77619dc30b1219100bdcf9820ea6676fc7d2a7156428009a1f4` | — | ECS4589 | .150, .163, 161.248.14.247 | `a34e235dc1e8b3d517d51f55172490b88f1a189b92f3e5eda35118c69e5dcf7a` |
| `6c43f41a...` | — | WIN-B6RRB4COC7N | .10 | — |
| `5c95e58b...` | — | ECS6382 | .177 | — |

---

## Protocol fingerprints

### TCP/8853 — Payload channel

**Client handshake magic (13 bytes):**
```
48 58 68 00 00 00 00 00 00 00 0c b0 00
```
- Bytes 0–2: `HXh` ASCII magic
- Bytes 8–12: length field (0x0CB000 = 831,488)

**Server response prefix (first 40 bytes):**
```
00 00 00 00 00 0c b0 00 [32-byte SHA-256 of payload PE]
```

### TCP/7070 — Steganographic beacon channel

**Primary magic (4 bytes):** `87 10 80 aa`  
**Variant magic (4 bytes):** `7e 02 80 aa`  
**Sub-header (12 bytes):** `tesd_key^123` (primary) / `fesd_key^123` (variant)  
**Carrier:** `test_key_123` repeating  
**Algorithm:** `carrier_byte XOR test_key_123[offset % 12] = payload_byte`

---

## Operator-defined strings

| String | Type | Notes |
|---|---|---|
| `47EAD770-C434-44E6-9C43-D4F2BA853E4C` | Campaign GUID | Embedded in beacon payload — zero public hits |
| `FP3-551D614579246CEF535C64FD346ACDBC` | Operator fingerprint | FP3- prefix scheme — zero public hits |
| `Software\MicrosoftUserAdmin` | Registry key | Fake-Microsoft persistence key |
| `OFFLINE_ENABLED` | Config flag | Second-stage config |
| `REPLACE_ENABLED` | Config flag | Second-stage config |

---

## Hosting infrastructure

| Field | Value |
|---|---|
| ASN | AS138995 ANTBOX1-AS-AP Antbox Networks Limited |
| Upstream | AS4907 BGPNET PTE LTD (Singapore) |
| Geo | Hong Kong egress |
| Abuse contact | abuse@antboxnetwork.com |
| CIDR (primary cluster) | 43.248.172.0/24 |
| CIDR (cross-prefix) | 161.248.14.0/24 |

---

## Triage submission references

| Task ID | Platform | Sample | Notes |
|---|---|---|---|
| 260512-czhztshw6j | Windows 10 x64 | ev2c34.exe (L1) | C2 traffic to 43.248.172.33 confirmed |
| 260512-cxy82adw6s | Windows 10 x64 | ev2f79.exe (L2) | VSS staging behavior, no C2 beacon |
