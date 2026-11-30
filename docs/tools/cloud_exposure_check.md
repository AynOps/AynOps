# `cloud_exposure_check`

Probe generated cloud-storage names using unauthenticated GET requests. This is active reconnaissance of guessed provider URLs; it does not establish resource ownership or access permissions beyond the observed HTTP status.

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
    "name": "cloud_exposure_check",
    "arguments": {
      "domain": "example.com"
    }
  }
}
```

## Example successful response

Illustrative tool-result payload, not the MCP response envelope or a live observation.
The example uses a compact offline fixture that replaces each provider’s generated name list with `["example"]`, giving three probes, all mocked as HTTP 404. Production normally generates 72 candidates. Findings are sorted here for readability; actual order is concurrent completion order.

```json
{
  "success": true,
  "domain": "example.com",
  "buckets_checked": 3,
  "findings": [
    {
      "bucket_name": "example",
      "provider": "AWS S3",
      "url": "https://example.s3.amazonaws.com/",
      "status": "NOT_FOUND",
      "severity": "INFO",
      "note": "Bucket does not exist"
    },
    {
      "bucket_name": "example",
      "provider": "AZURE",
      "url": "https://example.blob.core.windows.net/example?restype=container&comp=list",
      "status": "NOT_FOUND",
      "severity": "INFO",
      "note": "Bucket does not exist"
    },
    {
      "bucket_name": "example",
      "provider": "GCP",
      "url": "https://storage.googleapis.com/example/",
      "status": "NOT_FOUND",
      "severity": "INFO",
      "note": "Bucket does not exist"
    }
  ],
  "total_exposed": 0,
  "total_private": 0,
  "total_not_found": 3
}
```

## Response field descriptions

| Field | Type / meaning |
|---|---|
| `success` | boolean; all candidate futures were collected, even if probes failed |
| `domain` | string; normalized domain |
| `buckets_checked` | integer; generated candidate count, not successful HTTP requests |
| `findings` | array; per-candidate results in completion order |
| `total_exposed` | integer; PUBLIC count |
| `total_private` | integer; EXISTS_PRIVATE count |
| `total_not_found` | integer; NOT_FOUND count |

Each normal finding has `bucket_name`, `provider`, `url`, `status`, `severity`, and `note` strings. Provider/status counts in this compact fixture are complete; no findings are omitted.

## Errors and timeouts

Invalid domain returns `{"success": false, "error": "Invalid domain format"}`. Each GET uses `timeout=5`; request exceptions become a finding with `status: ERROR`, `severity: INFO`, URL and exception note. Unexpected worker exceptions produce only `status: ERROR` and `note`. Errors outside worker/request boundaries may propagate. Ten workers execute requests concurrently; redirects can add requests, and no overall deadline is imposed.

## Notes and limitations

The registrable-domain label is extracted with tldextract; suffix data/cache behavior follows its defaults. Names use the base label and 17 suffixes: assets, backup, backups, dev, prod, production, staging, stage, test, media, static, files, uploads, images, cdn, storage, data. Six additional names use assets/backup/media/static/cdn/files plus `.BASE.com` for AWS/GCP, regardless of the original TLD. Azure removes non-alphanumeric characters and concatenates prefixes/suffixes. Duplicate names are removed. Ordinary labels generate 24 names per provider (72 probes); sanitization/collisions may reduce that count. AWS dotted names use path-style URLs; GCP uses storage.googleapis.com; Azure uses the same candidate as account and container. Redirects follow requests defaults. Classification is solely HTTP status: 200 → PUBLIC/CRITICAL; 403 → EXISTS_PRIVATE/INFO; 404 and every other non-200/non-403 status → NOT_FOUND/INFO. A 200 response is not parsed to verify a bucket listing, and 403/404 do not independently prove ownership or nonexistence. Treat labels as heuristics requiring manual confirmation. ERROR findings are excluded from all three totals. No objects are written, deleted or enumerated beyond the fetched response.

## API key requirements

None required.

## Related tools

[`subdomain_takeover`](subdomain_takeover.md), [`dns_enumeration`](dns_enumeration.md). See the [tools index](README.md).
