# Cybersecurity Research

Threat intelligence research and defender-focused detection material for novel malware campaigns.

This repository documents end-to-end investigations and publishes the IOCs, YARA rules, Suricata rules, and technical findings needed to detect and defend against the campaigns analyzed.

The investigations cover the full chain — initial PCAP, binary reverse engineering, and infrastructure mapping — but everything published here is oriented toward one purpose: **helping defenders catch these campaigns in their own environments**.

---

## About

I focus on threat research, malware reverse engineering, and OSINT-based infrastructure analysis. My priority is producing detection material that catches future variants of a family, not one-time IOC drops on a single sample.

**Certifications:** CompTIA CySA+ · CompTIA Security+ · EC-Council CTIA · EC-Council CSA · ISC2 CC

**Tooling:** Wireshark · Ghidra · Censys · Silent Push · Validin · Hunt.io · Microsoft Sentinel · Microsoft Defender · SonicWall · Shodan · VirusTotal

---

## Contents

### `/investigations/`

| Investigation | Highlights |
|---|---|
| [DonutCluster / AS138995](https://github.com/yankywilson/donutcluster-AS138995/blob/main/investigations/donutcluster) | Novel DonutLoader variant. Dual-channel custom C2: TCP/8853 payload delivery (HXh protocol, 40-byte framing header + SHA-256 integrity hash) and TCP/7070 steganographic beacon disguised as repeating debug traffic. Reflective DLL loader, recoverable CFG1 config structure, 10-host operator cluster across 4 operator-machine identities on AS138995 Antbox Networks (HK). Commercial feed misclassification: Hunt.io labeled all port-8853 cluster hosts "Chalubo RAT" — a Linux SSH-brute-force botnet — via port-keyed signature collision; all six affected hosts carried an identical batch-pipeline timestamp (2026-04-29T02:08:10) rather than individual first-seen dates. Includes YARA, Suricata, and IOC lists. |

### `/portfolio/`

Curated portfolio of cybersecurity work — digital forensics, APT threat hunting, AiTM containment, vulnerability discovery, and firewall audits.

---

## Investigation philosophy

Every investigation in this repository follows three principles:

1. **Defender-first.** The output is detection material someone can deploy: YARA, Suricata, IOC lists, technical writeups that let other analysts catch the same family.
2. **First-hand work only.** Pivots, analysis, and detection logic are derived directly from samples and PCAPs, not from existing vendor writeups.
3. **Conservative attribution.** Confidence levels are stated explicitly using ICD-203 language. Named individuals are not published — those are treated as investigative leads handled through proper coordinated-disclosure channels.

---

## Licensing

Code (YARA, Suricata, scripts) released under the [MIT License](https://github.com/yankywilson/donutcluster-AS138995/blob/main/LICENSE).
Prose and technical writeups released under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

If you cite or reuse material from this repository, attribution is appreciated.

---

## Contact

Reach out via GitHub.
