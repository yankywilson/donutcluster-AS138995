# DonutCluster Infrastructure Map

**Provider:** AS138995 Antbox Networks Limited (Hong Kong) / AS4907 BGPNET PTE LTD (Singapore upstream)  
**Total confirmed hosts:** 10 across 4 operator-machine identities  
**Campaign active:** December 2025 — May 2026 (confirmed, likely ongoing)

---

## Cluster overview

```
DONUTCLUSTER OPERATOR — AS138995 Antbox Networks (HK)
══════════════════════════════════════════════════════

Sub-cluster A — "DESKTOP-0Q92AP7" (Windows 10/11 admin host)
  43.248.172.33   RDP/48051   cert e48e6796...d9bfd951
                  TCP/8853 payload delivery + TCP/7070 stego beacon
                  Hunt.io first seen: 2026-04-22
                  Triage detonation confirmed: 2026-05-12

  43.248.172.34   RDP/48051   cert e48e6796...d9bfd951  ← SAME CERT = SAME ADMIN HOST
                  TCP/8853 active 2026-04-22
                  Hunt.io confirmed sibling C2

Sub-cluster B — "ECS4589" (Alibaba Cloud ECS instance, Server 2022+)
  43.248.172.150  RDP/42371   cert f932a115...8009a1f4
  43.248.172.163  RDP/42371   cert f932a115...8009a1f4  ← SAME CERT = SAME VM IMAGE
  161.248.14.247  RDP/42371   cert f932a115...8009a1f4
                  (different /24, same ASN AS4907)
                  Hunt.io activity on port 4443: 2026-04-16

Sub-cluster C — "WIN-B6RRB4COC7N" (Windows Server — oldest deployment)
  43.248.172.10   RDP/56514   cert 6c43f41a...
                  Cert created: 2025-12-17  ← CAMPAIGN ORIGIN DATE
                  Oldest machine in the cluster

Sub-cluster D — "ECS6382" (Alibaba Cloud ECS — newest deployment)
  43.248.172.177  RDP/3389    cert 5c95e58b...
                  Cert created: 2026-05-07  ← Stood up 5 days before detonation
                  Standard RDP port = operator carelessness on fresh box

Additional cluster members (certs not pulled):
  43.248.172.7    RDP/64951
  43.248.172.167  RDP/3389
  43.248.172.169  RDP/3389
  43.248.172.37   port 9091  (Hunt.io 2026-04-15)
```

---

## Host detail table

| IP | RDP Port | Cert CN | Cert SHA-256 | SPKI SHA-256 | First Seen | Notes |
|---|---|---|---|---|---|---|
| 43.248.172.33 | 48051 | DESKTOP-0Q92AP7 | `e48e6796...d9bfd951` | `aecc86e8...d9d905` | 2026-04-22 | Primary C2, PCAP-confirmed |
| 43.248.172.34 | 48051 | DESKTOP-0Q92AP7 | `e48e6796...d9bfd951` | `aecc86e8...d9d905` | 2026-04-22 | Sibling C2, same cert |
| 43.248.172.150 | 42371 | ECS4589 | `f932a115...8009a1f4` | `a34e235d...e5dcf7a` | 2026-04-11 | ECS VM clone |
| 43.248.172.163 | 42371 | ECS4589 | `f932a115...8009a1f4` | `a34e235d...e5dcf7a` | 2026-04-11 | ECS VM clone |
| 161.248.14.247 | 42371 | ECS4589 | `f932a115...8009a1f4` | `a34e235d...e5dcf7a` | 2026-04-16 | Different /24, same operator |
| 43.248.172.10 | 56514 | WIN-B6RRB4COC7N | `6c43f41a...` | — | 2025-12-17 | Oldest box, campaign origin |
| 43.248.172.177 | 3389 | ECS6382 | `5c95e58b...` | — | 2026-05-07 | Newest, loose OPSEC |
| 43.248.172.7 | 64951 | — | — | — | — | Cert not pulled |
| 43.248.172.167 | 3389 | — | — | — | — | Cert not pulled |
| 43.248.172.169 | 3389 | — | — | — | — | Cert not pulled |

---

## Certificate pivot methodology

All hosts were identified by pivoting from the primary C2 RDP certificate fingerprint. Operator exposed RDP on every host using self-signed certificates with default Windows hostnames — never renamed from provisioning defaults.

**Key pivot 1:** Cert `e48e6796...d9bfd951` (DESKTOP-0Q92AP7) appears on both .33 and .34 → same Windows admin machine administering both C2s.

**Key pivot 2:** Cert `f932a115...8009a1f4` (ECS4589) appears on .150, .163, and 161.248.14.247 → operator deployed identical Alibaba Cloud ECS VM image to three instances.

**SPKI fingerprints for long-term tracking:**  
These survive cert renewal if the operator keeps the same private key.
- Sub-cluster A SPKI: `aecc86e815945559dd687207f83331c6223877d127f8058d77bcc3dcded9d905`
- Sub-cluster B SPKI: `a34e235dc1e8b3d517d51f55172490b88f1a189b92f3e5eda35118c69e5dcf7a`

---

## Adjacent infrastructure

The 161.248.14.x prefix (same ASN AS4907) hosted known Chinese-developed RAT C2s during the same period:

| IP | Port | Label | Notes |
|---|---|---|---|
| 161.248.14.125 | 444 | Setcode RAT / C2 | 2026-04-29 Hunt.io |
| 161.248.14.135 | 444 | Setcode RAT / C2 | 2026-04-29 Hunt.io |

Setcode and Vshell are Chinese-developed open-source C2 frameworks. Their presence on the same ASN corroborates the operator nationality assessment.

---

## Hunt.io commercial feed finding

**Mislabel:** Hunt.io labeled port-8853 hosts as "Chalubo RAT" — a Linux SSH brute-force DDoS botnet — via a port-8853 signature collision.

**Synthetic timestamp:** All six Chalubo-labeled hosts carried identical first-seen timestamp `2026-04-29T02:08:10` — a pipeline batch-ingest date, not individual observation times.

**Affected IPs in Hunt.io export:**

| IP | Port | Hunt.io Label | Batch Timestamp |
|---|---|---|---|
| 104.233.166.194 | 8853 | Chalubo RAT | 2026-04-29T02:08:10 |
| 217.147.172.205 | 8853 | Chalubo RAT | 2026-04-29T02:08:10 |
| 217.147.172.216 | 8853 | Chalubo RAT | 2026-04-29T02:08:10 |
| 217.147.172.218 | 8853 | Chalubo RAT | 2026-04-29T02:08:10 |
| 91.208.162.187 | 8853 | Chalubo RAT | 2026-04-29T02:08:10 |
| 91.208.206.190 | 8853 | Chalubo RAT | 2026-04-29T02:08:10 |

The 217.147.172.x range was flagged in this investigation as a candidate parallel DonutLoader cluster; verification pending.

---

## Attribution assessment

**ICD-203 language:** *Likely a Chinese-speaking financially-motivated operator.* Not assessed to be state-affiliated.

| Axis | Evidence | Score |
|---|---|---|
| 1. Hosting region | AS138995 Antbox Networks — HK shell company, China-tied | ✅ |
| 2. Working hours | RDP cert generation timestamps 15:30–18:30 UTC = UTC+8 evening hours | ✅ |
| 3. Language artifacts | Pending full RE of second-stage payload | — |
| 4. Target selection | Heavy Chinese AV targeting (360, Tencent QQ, Kingsoft, Huorong) + Korean AhnLab V3 + global Defender | ✅ |
| 5. Tool ecosystem | Alibaba Cloud ECS default naming (ECS4589, ECS6382) + adjacent Setcode/Vshell C2s | ✅ |
| 6. Payment rails | Not observed | — |

4-axis convergence = **moderate confidence** per ICD-203. Chinese AV inclusion contradicts state-aligned PRC TTPs; consistent with a financially-motivated Chinese-speaking ransomware affiliate.
