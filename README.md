# Digital Forensics & Cyber Threat Investigations Portfolio
Hands-on network forensics, packet-level threat hunting, and intrusion extracting defanged Indicators of Compromise (IOCs), and mapping adversary behaviour.

## Investigative Methodology & Toolset
- **Packet & Protocol Analysis:** Wireshark (custom triage profiles and  protocol hierarchy)
- **Threat Intelligence & Enrichment:** VirusTotal (Passive DNS, Community & Relations pivoting), WHOIS/ASN attribution

---

## Case Studies & Investigation Index

| # | Investigation / Case Title | Platform / Source | Primary Focus & Techniques | Report |
| :--- | :--- | :--- | :--- | :--- |
| **01** | **Phishing-to-Cobalt Strike C2 & Mailspam Traffic Analysis** (*Carnage*) | TryHackMe (PCAP via Brad Duncan) | HTTP/ZIP header carving, TLS certificate CA verification, malleable C2 masquerading, DNS IP-check triage, SMTP mailspam extraction | [View Case Report](./cases/01-carnage_cobalt_strike_triage.md) |

## Repository Structure
```text
Digital-Forensics/
├── README.md                                      # Repository overview & case study index
├── cases/
│   └── 01-carnage_cobalt_strike_triage.md         # Full packet triage report & defanged IOCs
└── rules/
    └── (upcoming) custom-snort.rules              # Custom IDS rules written from analyzed PCAPs
