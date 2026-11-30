import importlib
import json
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

root = Path(__file__).resolve().parents[1]


def mod(n):
    return importlib.import_module("tools." + n)


def resp(url="https://example.com/", text="", status=200, data=None):
    r = MagicMock()
    r.url = url
    r.text = text
    r.status_code = status
    r.headers = {}
    r.json.return_value = data
    r.raise_for_status.return_value = None
    return r


def test_documented_examples_match_offline_tool_outputs(monkeypatch):
    def unexpected_network(*args, **kwargs):
        raise AssertionError("Documentation examples must not use live networking")

    monkeypatch.setattr("requests.get", unexpected_network)
    monkeypatch.setattr("requests.sessions.Session.request", unexpected_network)
    monkeypatch.setattr("socket.create_connection", unexpected_network)
    results = {}
    a = mod("asn_tool")
    sock = MagicMock()
    sock.recv.side_effect = [
        b"AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name\n64500 | 192.0.2.10 | 192.0.2.0/24 | ZZ | arin | 2000-01-01 | EXAMPLE-NET\n",
        b"",
    ]
    sock.__enter__.return_value = sock
    with patch.object(a.socket, "create_connection", return_value=sock):
        results["asn_lookup"] = a.asn_lookup("192.0.2.10")
    c = mod("cve_tool")
    with patch.object(
        c.requests, "get", return_value=resp(data={"vulnerabilities": []})
    ):
        results["cve_lookup"] = c.cve_lookup("example_product", "1.2.3")
    c = mod("cloud_exposure_tool")
    # Compact fixture: only the base candidate; production uses the documented full name lists.
    with (
        patch.object(c, "generate_bucket_names", return_value=["example"]),
        patch.object(c.tldextract, "extract", return_value=MagicMock(domain="example")),
        patch.object(c.requests, "get", return_value=resp(status=404)),
    ):
        results["cloud_exposure_check"] = c.cloud_exposure_check("example.com")
    results["cloud_exposure_check"]["findings"].sort(key=lambda x: x["provider"])
    r = mod("robots_txt_tool")
    with patch.object(
        r.requests,
        "get",
        return_value=resp(
            "https://example.com/robots.txt",
            "User-agent: *\nAllow: /public/\nDisallow: /admin/\nSitemap: https://example.com/sitemap.xml\n",
        ),
    ):
        results["robots_txt_inspect"] = r.robots_txt_inspect("example.com")
    h = mod("hibp_tool")
    with (
        patch.object(h.os, "getenv", return_value="synthetic-test-key"),
        patch.object(h.requests, "get", return_value=resp(status=404)),
    ):
        results["hibp_check"] = h.hibp_check("person@example.com")
    t = mod("redirect_tracer")
    session = MagicMock()
    session.get.return_value = resp()
    with patch.object(t.requests, "Session", return_value=session):
        results["trace_redirects"] = t.trace_redirects("https://example.com/")
    s = mod("subdomain_takeover_tool")
    with patch.object(
        s, "dns_enumeration", return_value={"success": True, "subdomains_found": []}
    ):
        results["subdomain_takeover"] = s.subdomain_takeover("example.com")
    f = mod("fullrecon_tool")
    registry = []
    for tool in f.TOOL_REGISTRY:
        v = dict(tool)
        v["fn"] = lambda *a, **k: {
            "success": False,
            "error": "Synthetic offline fixture",
        }
        registry.append(v)

    class FixedDatetime:
        @staticmethod
        def now(tz):
            return datetime(2026, 11, 30, 0, 0, 0, tzinfo=UTC)

    with (
        patch.object(f, "TOOL_REGISTRY", registry),
        patch.object(f, "datetime", FixedDatetime),
    ):
        results["full_recon"] = f.full_recon("example.com")
    for name, result in results.items():
        text = (root / "docs/tools" / f"{name}.md").read_text()
        start = text.index("## Example successful response")
        a = text.index("```json\n", start) + 8
        b = text.index("\n```", a)
        expected = json.loads(text[a:b])
        if name == "cloud_exposure_check":
            expected["findings"].sort(key=lambda x: x["provider"])
        assert expected == result, name


def test_registered_tools_have_complete_linked_references():
    import re

    names = re.findall(r"mcp\.tool\(\)\((\w+)\)", (root / "server.py").read_text())
    sections = [
        "Parameters",
        "Optional parameters",
        "Example MCP request",
        "Example successful response",
        "Response field descriptions",
        "Errors and timeouts",
        "Notes and limitations",
        "API key requirements",
        "Related tools",
    ]
    for name in names:
        text = (root / "docs/tools" / f"{name}.md").read_text()
        for section in sections:
            assert f"## {section}" in text, (name, section)
        for index in ["README.md", "docs/tools/README.md"]:
            assert f"[`{name}`](" in (root / index).read_text(), (index, name)
