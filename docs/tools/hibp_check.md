# `hibp_check`

Query Have I Been Pwned breach data for an email address or the breach catalogue for a domain. Email and domain modes have different meanings: domain mode filters breach metadata by the breached service’s Domain field; it does not enumerate compromised employee accounts.

## Parameters

`query` (required string): email address or fully qualified domain. Surrounding whitespace is trimmed. A simple email pattern is tried first; otherwise the shared domain normalizer/validator is used. Email spelling/case is preserved; domains are lowercased and trailing dots removed. URLs and bare names are rejected.

## Optional parameters

None. All other settings described below are implementation constants, not MCP arguments.

## Example MCP request

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "hibp_check",
    "arguments": {
      "query": "person@example.com"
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
  "query": "person@example.com",
  "type": "email",
  "breached": false,
  "total_breaches": 0,
  "breaches": [],
  "pastes_found": 0,
  "risk_level": "NONE"
}
```

## Response field descriptions

| Field | Type / meaning |
|---|---|
| `success` | boolean; primary breach request completed or email lookup returned 404 |
| `query` | string; trimmed email or normalized domain |
| `type` | email or domain |
| `breached` | boolean; total_breaches > 0 |
| `total_breaches` | integer; number of normalized breach records |
| `breaches` | array; normalized breach records |
| `pastes_found` | integer; email mode only; supplemental paste count, or zero when unavailable |
| `risk_level` | NONE (0), LOW (1–2), MEDIUM (3–5), HIGH (6–10), CRITICAL (>10); based only on breach count |
| `recommendation` | string; domain mode only when records exist; static password-reset advice, not account-level evidence |

Each breach entry has `name` (Name, fallback Title, fallback Unknown), `breach_date`, `pwn_count`, `data_exposed` (array, default empty), and `description` (string, default empty). Dates/counts are copied from upstream and can be null.

## Errors and timeouts

Invalid query returns `Invalid input. Provide an email address or domain name.` Missing key returns `HIBP_API_KEY environment variable is required`. HTTP 401 → `HIBP API key is invalid or unauthorized`; 429 → `HIBP rate limit exceeded. Retry after a short delay.` Other HTTP errors start `HIBP API request failed:`. Timeout → `HIBP API request timed out`; connection errors start `Could not connect to HIBP API:`. Other caught exceptions return their message. Each request has `timeout=20`, without retry/backoff or an overall deadline. Email breach 404 returns an empty success immediately, without checking pastes.

## Notes and limitations

Email mode calls `/breachedAccount/{email}` with truncateResponse=false, then `/pasteAccount/{email}` if the primary lookup did not return 404. Supplemental paste 404/401/403, other request failures and timeouts are reduced to zero; zero is therefore not proof of no pastes. A malformed successful paste JSON can still fail the whole call through the outer exception handler. Domain mode calls `/breaches?Domain=...` and returns no pastes_found. No pagination or account-password checking is performed. Breach descriptions can contain upstream HTML: render as untrusted data. Absence from the dataset does not prove absence of compromise. The static domain recommendation should not be interpreted as proof every account needs resetting. Queries are transmitted to HIBP; use only identities you are authorized to assess.

## API key requirements

`HIBP_API_KEY` is required by this implementation in both modes, including the catalogue query. Supply it through the process environment; never put a key in MCP arguments, examples or committed files.

## Related tools

[`email_security_check`](email_security_check.md), [`ip_reputation`](ip_reputation.md). See the [tools index](README.md).
