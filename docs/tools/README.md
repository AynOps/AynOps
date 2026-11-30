# AynOps tools

This index lists the tools currently registered by the MCP server. Every registered tool has a dedicated reference linked below. When adding a tool, add its page and update this index and the root README in the same change.

## Included in `full_recon`

| Tool | Description | Documentation |
|---|---|---|
| [`whois_lookup`](whois_lookup.md) | Domain registration data — registrant organization, registrar, creation date, expiry, and name servers | Available |
| [`dns_enumeration`](dns_enumeration.md) | Enumerates DNS records and common subdomains | Available |
| [`port_scan`](port_scan.md) | Nmap-powered port scanner with service and version detection | Available |
| [`ssl_inspect`](ssl_inspect.md) | Inspects SSL/TLS certificates, cipher strength, SANs, and TLS version | Available |
| [`email_security_check`](email_security_check.md) | Checks SPF, DKIM, and DMARC configuration | Available |
| [`tech_stack_detect`](tech_stack_detect.md) | Detects web servers, CMSs, JavaScript frameworks, CDNs, and analytics | Available |
| [`cert_transparency`](cert_transparency.md) | Queries Certificate Transparency logs and extracts certificate and subdomain information | Available |
| [`asn_lookup`](asn_lookup.md) | Looks up ASN and network ownership information through Team Cymru WHOIS | Available |
| [`ip_reputation`](ip_reputation.md) | Checks whether an IP is flagged as malicious through AbuseIPDB | Available |
| [`headers_analyzer`](headers_analyzer.md) | Analyzes HTTP security headers and reports misconfigurations with per-header severity ratings | Available |
| [`full_recon`](full_recon.md) | Combines results from the core reconnaissance tools into a single report | Available |

## Standalone tools

| Tool | Description | Documentation |
|---|---|---|
| [`cve_lookup`](cve_lookup.md) | Searches the NVD for known CVEs by software and version | Available |
| [`cloud_exposure_check`](cloud_exposure_check.md) | Checks for publicly accessible cloud storage buckets | Available |
| [`trace_redirects`](trace_redirects.md) | Traces an HTTP redirect chain and flags suspicious hops | Available |
| [`robots_txt_inspect`](robots_txt_inspect.md) | Fetches and parses `robots.txt` for hidden directories and sitemaps | Available |
| [`subdomain_takeover`](subdomain_takeover.md) | Checks discovered subdomains for takeover indicators | Available |
| [`hibp_check`](hibp_check.md) | Queries email breach/paste records or breach-catalogue metadata by service domain | Available |
