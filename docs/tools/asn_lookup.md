# `asn_lookup`

Look up routing and network ownership using Team Cymru WHOIS. Use it to identify the network associated with an IP or the first address resolved for a hostname; ASN ownership is not an abuse verdict.

## Parameters

`target` (required string): IP address or hostname. Surrounding whitespace is stripped. A URL is reduced to its authority; a single numeric `:port` suffix is removed. This tool does not use the shared domain validator. Use a plain hostname or unbracketed IP for predictable behavior.

## Optional parameters

None. All other settings described below are implementation constants, not MCP arguments.

## Example MCP request

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "asn_lookup",
    "arguments": {
      "target": "192.0.2.10"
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
  "ip": "192.0.2.10",
  "asn": "AS64500",
  "bgp_prefix": "192.0.2.0/24",
  "country": "ZZ",
  "registry": "arin",
  "allocated": "2000-01-01",
  "organization": "EXAMPLE-NET"
}
```

## Response field descriptions

| Field | Type / meaning |
|---|---|
| `success` | boolean; lookup and parsing completed |
| `ip` | string; queried IP (literal input or first getaddrinfo result) |
| `asn` | string; AS-prefixed numeric ASN |
| `bgp_prefix` | string; routing prefix from WHOIS |
| `country` | string; reported country code, not proven physical location |
| `registry` | string; registry identifier |
| `allocated` | string; allocation date as supplied, not parsed |
| `organization` | string; AS name from field seven |

## Errors and timeouts

Failures return `{"success": false, "error": "..."}`. DNS failure: `Failed to resolve domain`; socket timeout: `Team Cymru WHOIS request timed out`; connection errors start `Could not connect to Team Cymru WHOIS service:`. Empty or nonnumeric/malformed data returns `Unexpected or malformed response from Team Cymru WHOIS`. Other caught exceptions return their message. TCP connect and socket reads use a 15-second timeout; OS DNS resolution has no explicit timeout here. There is no total-call deadline.

## Notes and limitations

The tool sends `begin`, `verbose`, the selected IP and `end` to `whois.cymru.com:43`, then reads until EOF. It accepts the first pipe-delimited row with at least seven fields and a numeric ASN. It neither queries every DNS address nor returns multiple origin ASNs. URL userinfo and bracketed IPv6 authorities are not specially cleaned. TCP port 43 must be reachable; private or unmapped addresses may have no usable row. Input IPs are not filtered to public address space. The synthetic example demonstrates shape, not a real Cymru allocation.

## API key requirements

None required.

## Related tools

[`dns_enumeration`](dns_enumeration.md), [`ip_reputation`](ip_reputation.md), [`full_recon`](full_recon.md). See the [tools index](README.md).
