# `subdomain_takeover`

Check DNS-discovered subdomains for service-specific takeover indicators using CNAME chains and HTTP fingerprints. Findings are evidence for review; no resource is registered, claimed or modified.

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
    "name": "subdomain_takeover",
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
  "subdomains_checked": 0,
  "vulnerable": [],
  "not_vulnerable": [],
  "unknown": [],
  "cname_chains": {},
  "total_vulnerable": 0
}
```

## Response field descriptions

| Field | Type / meaning |
|---|---|
| `success` | boolean; discovery and sequential assessment completed |
| `domain` | string; normalized input |
| `subdomains_checked` | integer; size of DNS enumeration subdomains_found |
| `vulnerable` | array; service fingerprint matches with evidence, not a completed takeover |
| `not_vulnerable` | array of subdomain strings; no CNAME or no matching HTTP indicator |
| `unknown` | array; DNS resolution, unsupported-service or probe failures |
| `cname_chains` | object; subdomain to traversed CNAME target array; absent when no chain |
| `total_vulnerable` | integer; length of vulnerable list |

### Finding details

A vulnerable entry contains `subdomain`, `cname`, `service`, `reason`, `severity` (HIGH), `confidence` (low/medium/high), and `evidence`. Evidence contains `url`, `final_url`, `status_code`, `redirect_chain`, `rejected_redirect_url`, `cross_host_redirect`, and `matched_indicator` (type/value or null). A matched body marker on the same host gives high confidence; a weak signal or cross-host destination lowers it, and both give low confidence. The label confirmed is internal fingerprint confirmation, not proof a provider will allow an attacker to claim the resource.

Unknown entries contain `subdomain`, `reason` and, depending on failure, `dns_error` or `probe_errors` (scheme/error and sometimes URL).

## Errors and timeouts

Invalid domain returns `Invalid domain format`. DNS-enumeration failure is returned as success=false with the upstream error or `DNS enumeration failed`. CNAME DNS exceptions, loops and depth overruns become unknown entries with dns_error; unsupported services become unknown; failed HTTP attempts become unknown with probe_errors. CNAME queries use lifetime=5; A/AAAA safety checks use lifetime=3; HTTP GETs use timeout=10. The depth guard reports an error after a chain exceeds five targets. HTTP probes start with HTTPS and fall back to HTTP after scheme failure; up to three redirects after the initial request are followed. Discovery has its own DNS bounds. There is no global deadline, and uncaught discovery/setup exceptions can propagate.

## Notes and limitations

Discovery reuses dns_enumeration, not certificate-transparency enumeration; unknown/unlisted subdomains are not assessed. Supported fingerprints are GitHub Pages, Heroku, AWS S3, Azure, Ghost, Shopify and Fastly. All configured status/body/header checks must match; response text and header matching are case-insensitive. Header checks with an empty expected value require presence. Service selection uses the final CNAME, so an unsupported final target can remain unknown even if an intermediate alias looks familiar. No CNAME is classified not_vulnerable, while unsupported CNAMEs are unknown; neither proves universal safety. A/AAAA prechecks reject private/reserved, loopback, link-local, multicast and unspecified addresses when observed. DNS precheck failures are ignored and requests resolves independently, leaving DNS-rebinding/TOCTOU limitations. Redirects outside the probed subdomain or its descendants are recorded but not fetched. Evidence final_url and redirect_chain can therefore include an unfetched rejected target. The synthetic example represents successful discovery with no subdomains. No API keys or resource-claim attempts are involved.

## API key requirements

None required.

## Related tools

[`dns_enumeration`](dns_enumeration.md), [`cloud_exposure_check`](cloud_exposure_check.md), [`cert_transparency`](cert_transparency.md). See the [tools index](README.md).
