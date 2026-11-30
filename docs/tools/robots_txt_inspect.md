# `robots_txt_inspect`

Fetch and parse robots.txt into crawler rule groups, path summaries and sitemap URLs. This exposes declared crawler preferences; it does not discover directories by requesting them or prove that paths exist.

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
    "name": "robots_txt_inspect",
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
  "robots_url": "https://example.com/robots.txt",
  "allowed_paths": [
    "/public/"
  ],
  "disallowed_paths": [
    "/admin/"
  ],
  "sitemaps": [
    "https://example.com/sitemap.xml"
  ],
  "host": null,
  "rules": [
    {
      "user_agents": [
        "*"
      ],
      "allow": [
        "/public/"
      ],
      "disallow": [
        "/admin/"
      ],
      "crawl_delay": null
    }
  ]
}
```

## Response field descriptions

| Field | Type / meaning |
|---|---|
| `success` | boolean; fetch and parsing completed |
| `domain` | string; normalized input, even after a cross-host redirect |
| `robots_url` | string; final response URL |
| `allowed_paths / disallowed_paths` | arrays of unique nonempty strings aggregated across groups |
| `sitemaps` | array of unique declared URLs; not fetched or validated |
| `host` | string or null; last nonempty Host directive |
| `rules` | array of groups with user_agents, allow, disallow arrays and crawl_delay string or null |

## Errors and timeouts

Invalid domain returns `Invalid domain format`. Requests exceptions after fallback return `Failed to fetch robots.txt: <message>`; other caught exceptions return their message. HTTPS GET uses `timeout=10.0`; any requests exception, including HTTP error status, triggers one HTTP fallback with the same timeout. Both requests follow redirects by default. No overall deadline or explicit response-size cap is provided. Missing robots.txt (e.g. 404 on both schemes) is a failure, not an empty success.

## Notes and limitations

Directive names are case-insensitive; inline comments are stripped at the first `#`. Blank lines do not split groups: a new User-agent after an allow/disallow/crawl-delay directive starts the next group. Consecutive user agents share a group. Empty allow/disallow directives are ignored; groups without user agents or without directives are dropped. Paths/user agents/sitemaps are deduplicated in first-seen order. Crawl-delay is retained as a string (not validated numerically); Host is non-standard. Unknown directives are ignored. The tool does not implement a full RFC 9309 access-decision engine, wildcard matching or per-agent policy precedence. Aggregated paths can belong to different agents and are not a single effective policy. Robots directives are public hints, not authorization or an access-control mechanism. A successful HTML response may parse into empty rules; content type is not validated.

## API key requirements

None required.

## Related tools

[`trace_redirects`](trace_redirects.md), [`headers_analyzer`](headers_analyzer.md). See the [tools index](README.md).
