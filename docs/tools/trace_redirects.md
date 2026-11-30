# `trace_redirects`

Trace HTTP redirects manually, retaining each response and heuristic security findings. Use it to review upgrades/downgrades, unexpected destinations and loops.

## Parameters

`url` (required string): HTTP/HTTPS URL or domain, optionally including path/query/port. Whitespace is trimmed and `http://` is prepended unless the value starts with HTTP/HTTPS. Initial hostname must pass the shared domain validator: IP literals and localhost are rejected. Explicit HTTP is intentional so HTTP-to-HTTPS upgrades can be observed.

## Optional parameters

None. All other settings described below are implementation constants, not MCP arguments.

## Example MCP request

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "trace_redirects",
    "arguments": {
      "url": "https://example.com/"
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
  "original_url": "https://example.com/",
  "final_url": "https://example.com/",
  "total_hops": 1,
  "chain": [
    {
      "hop": 1,
      "url": "https://example.com/",
      "status_code": 200,
      "redirect_to": null,
      "issue": null
    }
  ],
  "issues_found": [],
  "security_notes": [
    "Chain stayed on HTTPS throughout \u2014 good",
    "No private IP redirects detected"
  ]
}
```

## Response field descriptions

| Field | Type / meaning |
|---|---|
| `success` | boolean; walk completed or stopped at a handled chain condition |
| `original_url` | string; normalized starting URL |
| `final_url` | string; terminal discovered destination, which may not have been requested |
| `total_hops` | integer; captured HTTP responses, including the initial response |
| `chain` | array; hop, url, status_code, redirect_to (string or null), issue (joined string or null) |
| `issues_found` | array; hop (integer or null), type, severity, description |
| `security_notes` | array of informational strings; not a security guarantee |

## Errors and timeouts

Invalid starting hostname returns `Invalid domain format`. Requests exceptions return `Connection failed: <message>` without partial chain data; other caught exceptions return their message. URL normalization/initial parsing are outside the walk exception boundary. Each Session GET uses `timeout=10`, allow_redirects=false, and browser-like headers. At most 15 responses are captured; no overall deadline is set. Nonredirect HTTP error statuses are recorded and can return success=true.

## Notes and limitations

Redirect codes are 301, 302, 303, 307, 308. Relative Location values use urljoin. Missing Location adds malformed_redirect/low and stops. Exact URL repetition adds redirect_loop/medium; 15 responses without termination add max_hops_exceeded/medium. More than five responses adds long_chain/low. HTTPS→HTTP adds tls_downgrade/critical. Literal private, loopback or link-local redirect IPs add private_ip_leak/high and stop before fetching. Host changes ignoring a leading www. add cross_domain_redirect/high; subdomains are otherwise treated as different hosts, and this does not prove an open redirect. An HTTP start that never discovers HTTPS adds no_tls_upgrade/high. Private-address detection does not resolve hostnames or pin DNS; it is not a complete SSRF defense. Only the starting hostname is domain-validated. The final URL can be an unfetched private destination, loop target or destination beyond the hop cap. The session can retain cookies across requests. Bodies are downloaded without an explicit size cap but omitted from results. TLS verification uses requests defaults.

## API key requirements

None required.

## Related tools

[`headers_analyzer`](headers_analyzer.md), [`ssl_inspect`](ssl_inspect.md), [`robots_txt_inspect`](robots_txt_inspect.md). See the [tools index](README.md).
