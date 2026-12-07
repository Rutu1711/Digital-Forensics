# Case Study 01: Phishing-to-Cobalt Strike C2 & Malspam Traffic Analysis
**Source:** TryHackMe (*Carnage* — PCAP courtesy of Brad Duncan) | **Tools:** Wireshark (`Forensics_Triage` profile), VirusTotal | **Focus:** Malware Delivery, Malleable C2 Beaconing, SMTP Malspam

## 1. Executive Summary
Packet-level forensic triage of `carnage.pcap` revealed that workstation `10.9.23.102` (Eric Fischer) downloaded a malicious ZIP archive (`documents.zip`) containing an Excel macro dropper (`chart-1530076591.xls`). Following execution, the host retrieved secondary payloads over HTTPS, established Cobalt Strike C2 channels using spoofed `ocsp.verisign.com` Host headers, queried `api.ipify.org` for external IP enumeration, and initiated automated outbound SMTP malspam campaigns.

## 2. Key Technical Takeaways & Wireshark Filters Learned
- **Resolving Domain Names from Suspicious IPs (`dns.a == <ip_address>`):** Used DNS `A`-record response filtering (e.g., `dns.a == 185.106.96.158`) to map outbound C2 IP connections back to the actual malicious domains resolved prior to connection, exposing spoofed HTTP `Host` headers.
- **Isolating Specific HTTP Verbs (`http.request.method == "<METHOD>"`):** Filtered by HTTP request methods (such as `GET` and `POST`) to separate initial payload downloads and C2 polling beacons from background web noise.
- **Targeting Traffic by HTTP Host Header (`http.host == "<domain_name>"`):** Isolated requests directed at specific domains (or masqueraded host headers like `ocsp.verisign.com`) to inspect full request URIs and server responses.
- **Extracting ZIP Metadata Without Downloading:** Inspected raw TCP/HTTP streams directly after the `PK` (`50 4B 03 04`) Local File Header magic bytes to recover embedded archive filenames (`chart-1530076591.xls`) safely without writing malicious artifacts to disk.
- **X.509 Certificate & CA Verification:** Expanded `TLSv1.2` handshake `Certificate` packets to read plaintext `issuer` Common Name fields (`Go Daddy Secure Certificate Authority - G2`) and identify compromised legitimate infrastructure.

## 3. Investigation Workflow
1. **Stage-One Delivery:** Filtered `http.request.method == "GET"` and followed the HTTP stream for `documents.zip` to extract the embedded `.xls` filename and identify the server stack (`LiteSpeed` / `PHP/7.2.34`).
2. **Stage-Two HTTPS Staging:** Inspected `tls.handshake.type == 1` (`Client Hello`) and subsequent `Certificate` packets to identify the three staging domains and issuing Certificate Authority.
3. **C2 Beaconing & Pivoting:** Used **Statistics > Conversations > IPv4 / TCP** to spot recurring outbound sessions to `185.106.96.158` and `185.125.204.174`, then pivoted via `dns.a == <ip_address>`, `http.host == "<domain_name>"`, and VirusTotal Community/Relations tabs to confirm Cobalt Strike infrastructure.
4. **Reconnaissance & Malspam:** Switched Wireshark's time display to UTC (`View > Time Display Format`) to pinpoint the `api.ipify.org` DNS lookup (`2021-09-24 17:00:04 UTC`), then filtered `smtp` and `smtp.req.command == "MAIL"` to document outbound malspam senders.

## 4. Extracted Indicators of Compromise (IOCs)
| Indicator Type | Defanged Value | Investigative Role |
| :--- | :--- | :--- |
| **Compromised Host** | `10.9.23.102` | Internal victim workstation |
| **Payload Archive / File** | `documents.zip` (`chart-1530076591.xls`) | Initial stage-one delivery archive & macro dropper |
| **Staging Infrastructure** | `finejewels[.]com[.]au` | Compromised HTTPS host serving stage-two payload |
| **Cobalt Strike C2 #1** | `185.106.96[.]158` (`survmeter[.]live`) | Primary C2 server; spoofed `Host: ocsp.verisign.com` |
| **Cobalt Strike C2 #2** | `185.125.204[.]174` (`securitybusinpuff[.]com`) | Secondary Cobalt Strike C2 infrastructure |
| **Reconnaissance API** | `api[.]ipify[.]org` | External IP check triggered post-infection |

## 5. Detection & Containment Recommendations
- Block outbound traffic to `185.106.96[.]158`, `185.125.204[.]174`, and associated C2 domains at the perimeter firewall.
- Enforce TLS inspection or alerting on mismatched SNI/HTTP `Host` headers (e.g., `ocsp.verisign.com` resolving to non-DigiCert/VeriSign ASN space).
- Isolate `10.9.23.102` for endpoint memory/disk triage and block unauthorized outbound SMTP (`TCP/25`, `587`) from non-mail-server subnets.
