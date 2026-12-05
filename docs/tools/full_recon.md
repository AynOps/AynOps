# `full_recon`

Orchestrate ten core reconnaissance tools in three dependency-aware thread-pool waves, then extract signals and format a threat-analysis input. This function does not itself call an LLM or produce a verified vulnerability report.

## Parameters

`domain` (required string): fully qualified domain, e.g. `example.com`. The shared normalizer trims whitespace, lowercases and removes trailing dots. URLs, ports, paths, IP literals, bare labels and `localhost` are rejected. Labels are limited to 63 characters and the whole domain to 253; the final label must contain at least two ASCII letters. Unicode IDNs must be supplied as ASCII/punycode where accepted by that validator.

## Optional parameters

None. All other settings described below are implementation constants, not MCP arguments.

## Example MCP request

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "full_recon",
    "arguments": {
      "domain": "example.com"
    }
  }
}
```

## Example successful response

Illustrative tool-result payload, not the MCP response envelope or a live observation.
The example uses synthetic or mocked data.

```json
{
  "success": true,
  "domain": "example.com",
  "scanned_at": "2026-11-30T00:00:00Z",
  "mode": "threat_analysis",
  "tool_coverage": {
    "whois": "failed \u2014 Synthetic offline fixture",
    "dns": "failed \u2014 Synthetic offline fixture",
    "ssl": "failed \u2014 Synthetic offline fixture",
    "email_security": "failed \u2014 Synthetic offline fixture",
    "asn": "failed \u2014 Synthetic offline fixture",
    "ports": "failed \u2014 Synthetic offline fixture",
    "techstack": "failed \u2014 Synthetic offline fixture",
    "headers": "failed \u2014 Synthetic offline fixture",
    "ct_logs": "failed \u2014 Synthetic offline fixture",
    "ip_reputation": "skipped \u2014 No IP address found \u2014 ip_reputation skipped"
  },
  "tools_summary": {
    "total": 10,
    "succeeded": 0,
    "skipped": 1,
    "failed": 9
  },
  "raw_results": {
    "whois": {
      "success": false,
      "error": "Synthetic offline fixture"
    },
    "dns": {
      "success": false,
      "error": "Synthetic offline fixture"
    },
    "ssl": {
      "success": false,
      "error": "Synthetic offline fixture"
    },
    "email_security": {
      "success": false,
      "error": "Synthetic offline fixture"
    },
    "asn": {
      "success": false,
      "error": "Synthetic offline fixture"
    },
    "ports": {
      "success": false,
      "error": "Synthetic offline fixture"
    },
    "techstack": {
      "success": false,
      "error": "Synthetic offline fixture"
    },
    "headers": {
      "success": false,
      "error": "Synthetic offline fixture"
    },
    "ct_logs": {
      "success": false,
      "error": "Synthetic offline fixture"
    },
    "ip_reputation": {
      "success": false,
      "skipped": true,
      "reason": "No IP address found \u2014 ip_reputation skipped"
    }
  },
  "pre_extracted_signals": {
    "domain_expiry_days": null,
    "dns_missing_records": [],
    "open_ports": [],
    "ssl_days_remaining": null,
    "software_detected": [],
    "ip_abuse_score": 0,
    "subdomain_count": 0,
    "missing_security_headers": [],
    "email_security": {},
    "ip_reputation_flagged": false,
    "asn_number": null,
    "asn_org": null,
    "asn_ip": null,
    "asn_country": null,
    "auto_warnings": []
  },
  "signals_block": "Domain expiry      : None days\nSSL days remaining : None days\nOpen ports         : none detected\nSoftware detected  : none\nSubdomains (CT)    : 0\nIP abuse score     : 0/100\nIP flagged malicious: False\nMissing sec headers: 0 \u2014 none\nMissing DNS records : none\nCVEs found         : none"
}
```

## Response field descriptions

| Field | Type / meaning |
|---|---|
| `success` | boolean; orchestration reached report construction, not all tools succeeded |
| `domain` | string; normalized input |
| `scanned_at` | string; completion UTC ISO timestamp ending Z |
| `mode` | string; threat_analysis |
| `tool_coverage` | object; registry key to success, skipped — reason, failed — error, or no result |
| `tools_summary` | object; total, succeeded, skipped, failed integer counts |
| `raw_results` | object; per-tool unmodified results, including failures and skips |
| `pre_extracted_signals` | object; normalized signals described below |
| `signals_block` | string; human-readable summary for downstream analysis |

### Wave registry

| Wave | Result keys → MCP tools |
|---|---|
| 1 | whois → whois_lookup; dns → dns_enumeration; ssl → ssl_inspect; email_security → email_security_check; asn → asn_lookup |
| 2 | ports → port_scan; techstack → tech_stack_detect; headers → headers_analyzer; ct_logs → cert_transparency |
| 3 | ip_reputation → ip_reputation (conditional) |

### Extracted signal fields

`domain_expiry_days` and `ssl_days_remaining` are numbers or null; `dns_missing_records`, `open_ports`, `software_detected`, `missing_security_headers`, and `auto_warnings` are arrays. `ip_abuse_score` and `subdomain_count` default to zero; `ip_reputation_flagged` defaults false. `asn_number`, `asn_org`, `asn_ip`, `asn_country` default null. `email_security` defaults to an empty object and, when available, holds security_score, rating, spf_found/spf_policy, dkim_found, dmarc_found/dmarc_policy. Defaults indicate absent/unusable observations as well as negative findings; correlate with coverage.

## Errors and timeouts

Invalid domain returns `{"success": false, "error": "Invalid domain format"}`. Exceptions inside a tool function are converted to that tool’s success=false/error result. A missing IP skips ip_reputation. Registry argument/condition callbacks and signal extraction are outside that per-tool exception boundary and can propagate exceptions. ThreadPoolExecutor waits for each wave to finish; there is no per-wave or global timeout/cancellation. Each tool retains its own request/subprocess limits. A hung underlying operation can delay the whole report.

## Notes and limitations

Wave 1 uses five workers, wave 2 four, and wave 3 one, with a barrier between waves. Registry keys differ from MCP names (see table). ports is called with scan_type=service; other configured defaults remain in effect. ip_reputation runs only when extract_ip finds an IP in a successful ASN result, otherwise the first A record in successful DNS records; it still needs ABUSEIPDB_API_KEY to succeed. No standalone CVE, cloud, redirect, robots, HIBP or takeover tool is automatically executed. cves_found may be read by the formatter if supplied, but the current registry/extractor does not populate it; a “CVEs found: none” summary is not evidence of an NVD lookup. Inspect coverage and raw_results before interpreting default zeros/empty collections. Successful orchestration can include every tool failing. signals_block omits some structured metadata, including ASN fields, so retain pre_extracted_signals and raw_results. This pipeline makes active network requests, including Nmap scans; use authorized targets. The example above makes the nine first/second-wave tools fail; IP reputation is skipped because no IP is available to show partial-failure semantics without scanning any host.

## API key requirements

No key is required to start. ABUSEIPDB_API_KEY is needed for a successful IP-reputation lookup; without it that tool can fail while the report still succeeds. HIBP_API_KEY is irrelevant to this pipeline. Nmap must be installed for the port tool.

## Related tools

[`asn_lookup`](asn_lookup.md), [`ip_reputation`](ip_reputation.md), [`port_scan`](port_scan.md), [`cve_lookup`](cve_lookup.md). See the [tools index](README.md).
