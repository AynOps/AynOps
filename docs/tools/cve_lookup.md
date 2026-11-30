# `cve_lookup`

Search NVD CVE API 2.0 by software and version, then filter records using vulnerable CPE version ranges. Use the results as candidate vulnerability intelligence, not proof of exploitability.

## Parameters

`software` and `version` (required strings). Both are stripped and must be nonempty. `version` must parse with `packaging.version.Version` (PEP 440, not strictly SemVer). Software is a keyword and an exact case-insensitive CPE vendor/product match; it is not a free-form product alias resolver.

## Optional parameters

None. All other settings described below are implementation constants, not MCP arguments.

## Example MCP request

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "cve_lookup",
    "arguments": {
      "software": "example_product",
      "version": "1.2.3"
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
  "software": "example_product",
  "version": "1.2.3",
  "total_results": 0,
  "cves": [],
  "version_filtering_applied": true
}
```

## Response field descriptions

| Field | Type / meaning |
|---|---|
| `success` | boolean; queries/filtering completed |
| `software / version` | strings; trimmed inputs |
| `total_results` | integer; length of the filtered cves list, not NVD totalResults |
| `cves` | array; simplified matching CVE records |
| `version_filtering_applied` | boolean; always true on success |

Each `cves` entry contains `cve_id` (string or null), `severity` (string), `score` (number or null), `published` and `last_modified` (source strings or null), and `description` (English text or empty string). CVSS selection prefers the first v3.1 metric, then v3.0, then v2; absent metrics yield `Unknown` and null.

## Errors and timeouts

Empty fields return `Software and version are required`. Invalid versions return an error beginning `Invalid version format:`. HTTP errors start `NVD API request failed:`; timeout is `NVD API request timed out`; connection failures start `Could not connect to NVD API:`. Other exceptions inside querying/filtering return their message. Each request has `timeout=60`; up to two sequential queries occur, with no overall deadline, retry or rate-limit backoff. Input trimming is outside the exception boundary.

## Notes and limitations

First query: `<software> <version>`; if it produces no filtered matches, query `<software>` instead. Both stages use the same filter. Each vulnerable CPE entry must match the vendor or product exactly (or a wildcard) and supply at least one explicit start/end version boundary. Inclusive/exclusive bounds are respected; unparseable bounds are excluded. Nested child nodes are traversed, but the full NVD AND/OR/negate applicability logic is not evaluated: any qualifying entry is sufficient. Exact CPE versions without range bounds and records without configurations are excluded, which can produce false negatives. Only the first API response page is processed; there is no pagination. A zero-result success does not mean the software is secure. No vectors, CWEs, references, exploit validation or remediation versions are returned.

## API key requirements

None required. The implementation does not read an NVD API-key environment variable.

## Related tools

[`tech_stack_detect`](tech_stack_detect.md), [`full_recon`](full_recon.md). See the [tools index](README.md).
