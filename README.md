# DonutCluster / AS138995 — Investigation Overview

**Status:** Complete  
**Sample acquired:** 2026-05-12  
**Triage IDs:** 260512-czhztshw6j · 260512-cxy82adw6s  
**Submitted to:** Halcyon TRIP (pending)  
**TLP:** CLEAR

---

## Summary

Two DonutLoader samples (score 10/10, tagged `family:donutloader, loader, ransomware`) acquired from Triage public corpus. Zero public coverage on all hashes at time of discovery.

First-stage loader beacons to a 10-host operator cluster on AS138995 Antbox Networks (Hong Kong) using a **dual-channel custom binary C2 protocol**:

- **TCP/8853** — payload delivery channel. HXh handshake, streams a second-stage PE with SHA-256 integrity verification.
- **TCP/7070** — steganographic beacon disguised as repeating `test_key_123` debug traffic. Carries host-survey data (username, machine info, injected process, campaign GUID, operator fingerprint).

The operator left RDP exposed on every cluster host using self-signed certificates with default Windows hostnames. Cert pivots unified 10 hosts across 4 operator-machine identities.

**Commercial feed finding:** Hunt.io labeled all port-8853 cluster hosts as "Chalubo RAT" — a Linux SSH brute-force DDoS botnet — via a port-keyed signature collision. All six affected hosts carried an identical batch-pipeline timestamp (`2026-04-29T02:08:10`) rather than individual observation dates, confirming the label was applied in a single ingest sweep rather than per-host observation.

---

## Sample chain

| Stage | SHA-256 | Filename | Role |
|---|---|---|---|
| Loader L1 | `d23caefe20f1437445e4289ea3d1be8fc0cd1f663b58b8e021cc69030c3e9109` | ev2c34.exe | DonutLoader stub, beacons to TCP/8853 |
| Loader L2 | `7faa409c8963491ce4bff9f6aa6eb8f3cde62d68583417087a13d1746b4de04b` | ev2f79.exe | Second loader variant, VSS staging |
| Second-stage | `e91ed1b6602b553358b297f5c46f99c627d29f071abaf3280c2f7a32dbcab778` | (in-memory) | Recovered from PCAP — never written to disk |
| Dropper artifact | `0250643af857245804b1836a240104cd8122c995d1e63f45c6ab6cb4d1065532` | ntrin.er | Encoded payload/config |
| Helper drop | `4c943abe26d3c3349c86f8b0da4f88bc3f11b8e76c2e1060e313f6d8258ba8f1` | ap.asin | Helper artifact written by L1 |

All five hashes returned zero public results at time of investigation.

---

## Key findings

1. **Dual-channel custom C2** — Two separate TCP channels with distinct protocols and roles. Neither matches any documented malware family protocol.
2. **Steganographic beacon** — TCP/7070 disguises host-survey data as `test_key_123` repeating debug spam. XOR decode reveals username, process info, campaign GUID, and operator fingerprint.
3. **Payload integrity verification** — Server prepends the payload's SHA-256 as a 32-byte integrity check before streaming the PE. Custom protocol, not a documented pattern.
4. **Commercial feed misclassification** — Hunt.io "Chalubo RAT" label on port-8853 hosts is a category error. Chalubo is a Linux SSH-DDoS botnet. These hosts serve a Windows ransomware loader.
5. **Synthetic timestamps** — Identical batch-pipeline timestamp across all six Chalubo-labeled hosts proves labels were applied in one sweep, not from individual observation.
6. **10-host operator cluster** — RDP cert pivots via Censys linked 10 hosts across 4 admin-machine identities using default Windows hostnames exposed on non-standard ports.
7. **Ransomware staging confirmed** — L2 variant dropped VSS artifacts via vssvc.exe privilege chain: SeBackupPrivilege, SeRestorePrivilege, SeTakeOwnershipPrivilege, SeManageVolumePrivilege.
8. **Attribution convergence** — 4-axis ICD-203 convergence (hosting, working hours, target selection, tooling) toward a Chinese-speaking financially-motivated operator.

---

## Files in this investigation

| File | Contents |
|---|---|
| `findings.md` | Full technical findings, evidence basis, and PCAP frame references |
| `protocol.md` | Dual-channel C2 protocol documentation — HXh and stego beacon |
| `infrastructure_map.md` | 10-host cluster map with cert fingerprints and operator identities |
| `iocs/iocs.md` | Complete IOC list — hashes, IPs, cert fingerprints, operator strings |
| `suricata/donutcluster.rules` | 5 Suricata rules — hash-independent, port-rotation-resistant |
| `yara/donutcluster.yar` | 3 YARA rules — second-stage payload, beacon framing, CFG1 config |
| `pcap_evidence_index.md` | Wireshark frame index for both PCAPs |
