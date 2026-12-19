import ipaddress
import string
import unittest
from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver

from tools import email_security_check
from tools.email_security_tool import (
    _check_dmarc,
    _discover_dynamic_selectors,
    _has_valid_rua,
    _is_dmarc_record,
    _is_spf_record,
    _is_valid_base64_key,
    _organizational_domain,
    _parse_dkim_record,
    _query_txt,
    _spf_policy,
)


class TestEmailSecurityScanner(unittest.TestCase):
    @patch("tools.email_security_tool.is_valid_domain")
    def test_invalid_domain_format(self, mock_is_valid):
        """Ensure invalid domains return a clean failure dictionary immediately."""
        mock_is_valid.return_value = False
        result = email_security_check("invalid_domain")
        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "Invalid domain format")

    def test_spf_policy_mapping(self):
        """Verify the 'all' mechanism is resolved via tokenization, not substring matching."""
        self.assertEqual(_spf_policy("v=spf1 include:_spf.google.com -all"), "fail")
        self.assertEqual(
            _spf_policy("v=spf1 include:spf.protection.outlook.com ~all"), "softfail"
        )
        self.assertEqual(_spf_policy("v=spf1 ?all"), "neutral")
        self.assertEqual(_spf_policy("v=spf1 +all"), "pass")
        # Bare 'all' is equivalent to '+all' per RFC 7208
        self.assertEqual(_spf_policy("v=spf1 all"), "pass")
        # Mechanisms are evaluated left-to-right: the first 'all' wins
        self.assertEqual(_spf_policy("v=spf1 ~all -all"), "softfail")
        # A redirect= modifier means the policy is delegated to the target
        self.assertEqual(_spf_policy("v=spf1 redirect=example.com"), "redirect")
        # ...but an explicit 'all' still takes precedence over redirect=
        self.assertEqual(_spf_policy("v=spf1 redirect=example.com -all"), "fail")
        # No 'all' and no redirect -> distinct 'missing' status
        self.assertEqual(_spf_policy("v=spf1 include:_spf.google.com"), "missing")
        # Substrings inside unrelated tokens must not false-match '-all'
        self.assertEqual(_spf_policy("v=spf1 include:send-all.example.com"), "missing")
        self.assertEqual(_spf_policy("v=spf1 -allow"), "missing")
        # Not a valid SPF record at all
        self.assertEqual(_spf_policy("V=SPF1 -all"), "unknown")
        self.assertEqual(_spf_policy("v=spf1foo -all"), "unknown")
        self.assertEqual(_spf_policy("not an spf record"), "unknown")
        self.assertEqual(_spf_policy("v = spf1 -all"), "unknown")
        self.assertEqual(_spf_policy(" v=spf1 -all"), "unknown")

    def test_is_spf_record(self):
        """RFC 7208 §4.5: only an exact 'v=spf1' version token qualifies."""
        self.assertTrue(_is_spf_record("v=spf1 -all"))
        self.assertTrue(_is_spf_record("v=spf1"))
        self.assertFalse(_is_spf_record("V=SPF1 -all"))
        self.assertFalse(_is_spf_record("v=spf1foo -all"))
        self.assertFalse(_is_spf_record("v=spf1;-all"))
        self.assertFalse(_is_spf_record("some other txt record"))
        self.assertFalse(_is_spf_record(""))
        # RFC 7208 section 4.5: no leading whitespace tolerance before the version tag
        self.assertFalse(_is_spf_record(" v=spf1 -all"))
        self.assertFalse(_is_spf_record("\tv=spf1 -all"))
        self.assertFalse(_is_spf_record("\nv=spf1 -all"))
        self.assertTrue(_is_spf_record("v=spf1 -all "))  # trailing whitespace is fine

    def test_organizational_domain(self):
        """The Organizational Domain comes from the Public Suffix List."""
        self.assertEqual(_organizational_domain("mail.example.co.uk"), "example.co.uk")
        self.assertEqual(_organizational_domain("a.b.example.com"), "example.com")
        self.assertEqual(_organizational_domain("example.com"), "example.com")
        self.assertIsNone(_organizational_domain("co.uk"))
        self.assertIsNone(_organizational_domain("localhost"))

    @staticmethod
    def _dns(records):
        """Build a fake _query_txt that answers from a name -> records map."""
        return lambda name: (records.get(name, []), False)

    def test_dmarc_inherited_from_organizational_domain(self):
        """RFC 7489 §6.6.3: a subdomain with no record uses its parent's."""
        dns_map = {"_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:a@b.co"]}
        with patch(
            "tools.email_security_tool._query_txt", side_effect=self._dns(dns_map)
        ):
            result = _check_dmarc("mail.example.com", [])
        self.assertTrue(result["found"])
        self.assertEqual(result["policy"], "reject")
        self.assertEqual(result["inherited_from"], "example.com")

    def test_dmarc_inherited_sp_overrides_p(self):
        """An inherited record applies sp= to the subdomain when present."""
        dns_map = {
            "_dmarc.example.com": ["v=DMARC1; p=reject; sp=none; rua=mailto:a@b.co"]
        }
        with patch(
            "tools.email_security_tool._query_txt", side_effect=self._dns(dns_map)
        ):
            sub = _check_dmarc("mail.example.com", [])
            org = _check_dmarc("example.com", [])
        self.assertEqual(sub["policy"], "none")
        self.assertEqual(org["policy"], "reject")
        self.assertIsNone(org["inherited_from"])

    def test_dmarc_own_record_wins_and_missing_stays_missing(self):
        """A subdomain's own record is used, and no record anywhere is not found."""
        own = {
            "_dmarc.mail.example.com": ["v=DMARC1; p=quarantine; rua=mailto:a@b.co"],
            "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:a@b.co"],
        }
        with patch("tools.email_security_tool._query_txt", side_effect=self._dns(own)):
            result = _check_dmarc("mail.example.com", [])
        self.assertEqual(result["policy"], "quarantine")
        self.assertIsNone(result["inherited_from"])
        with patch("tools.email_security_tool._query_txt", side_effect=self._dns({})):
            missing = _check_dmarc("mail.example.com", [])
        self.assertFalse(missing["found"])
        self.assertIsNone(missing["inherited_from"])

    def test_parse_dkim_record(self):
        """RFC 6376: distinguish active, revoked, malformed and unrelated records."""
        # Active key
        status, _ = _parse_dkim_record(
            "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
        )
        self.assertEqual(status, "active")
        # The v= tag is optional — a valid p= alone is still an active record
        self.assertEqual(
            _parse_dkim_record("p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A")[0], "active"
        )
        # Unknown extension tags (containing '_') are ignored
        self.assertEqual(_parse_dkim_record("v=DKIM1; x_foo=bar; p=MIIB")[0], "active")
        # Empty p= is a revoked key, not an active one
        self.assertEqual(_parse_dkim_record("v=DKIM1; p=")[0], "revoked")
        self.assertEqual(_parse_dkim_record("v=DKIM1; p=   ")[0], "revoked")
        # v=DKIM1 without p= is malformed (p= is required)
        self.assertEqual(_parse_dkim_record("v=DKIM1; k=rsa")[0], "malformed")
        # Version tag is case-sensitive — must be exactly 'DKIM1'
        self.assertEqual(_parse_dkim_record("v=dkim1; p=MIIB")[0], "malformed")
        # v= must be the first tag when present
        self.assertEqual(_parse_dkim_record("p=MIIB; v=DKIM1")[0], "malformed")
        # Whitespace inside a tag name invalidates the record
        self.assertEqual(_parse_dkim_record("v =DKIM1; p=MIIB")[0], "malformed")
        # Tag names are case-sensitive — 'P=' is not the p= tag
        self.assertEqual(_parse_dkim_record("v=DKIM1; P=MIIB")[0], "malformed")
        # Duplicate tag names invalidate the record
        self.assertEqual(_parse_dkim_record("v=DKIM1; p=MIIB; p=MIIC")[0], "malformed")
        # A p= value that is not base64 public-key data is malformed
        self.assertEqual(
            _parse_dkim_record("v=DKIM1; p=not-a-public-key!")[0], "malformed"
        )
        # Unrelated TXT records are not DKIM records
        self.assertEqual(
            _parse_dkim_record("google-site-verification=abc123")[0], "not_dkim"
        )
        self.assertEqual(_parse_dkim_record("v=spf1 -all")[0], "not_dkim")
        self.assertEqual(_parse_dkim_record("")[0], "not_dkim")

    def test_dkim_fws_handling(self):
        """RFC 6376 §3.6.1: FWS (SP, HTAB, CR, LF) is permitted within p= key data; non-FWS whitespace is malformed."""
        valid_key = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
        # Clean key -> active
        self.assertEqual(_parse_dkim_record(f"v=DKIM1; p={valid_key}")[0], "active")
        self.assertTrue(_is_valid_base64_key(valid_key))

        # SP/HTAB-wrapped key -> active
        ws_wrapped = f" \t{valid_key}\t "
        self.assertEqual(_parse_dkim_record(f"v=DKIM1; p={ws_wrapped}")[0], "active")
        self.assertTrue(_is_valid_base64_key(ws_wrapped))

        # Folding CRLF followed by WSP (leading, trailing) -> active
        folded = " \r\n\t" + valid_key + "\r\n\t "
        self.assertEqual(_parse_dkim_record(f"v=DKIM1; p={folded}")[0], "active")
        self.assertTrue(_is_valid_base64_key(folded))

        # Key with internal space/folding FWS -> active
        internal_fws = valid_key[:10] + " \r\n\t " + valid_key[10:]
        self.assertEqual(_parse_dkim_record(f"v=DKIM1; p={internal_fws}")[0], "active")
        self.assertTrue(_is_valid_base64_key(internal_fws))

        # Bare CR, bare LF, and CRLF not followed by WSP *inside* the key
        # data are not FWS -> malformed.
        bad_keys = [
            valid_key[:10] + "\r" + valid_key[10:],
            valid_key[:10] + "\n" + valid_key[10:],
            valid_key[:10] + "\r\n" + valid_key[10:],
        ]
        for bad_key in bad_keys:
            self.assertEqual(
                _parse_dkim_record(f"v=DKIM1; p={bad_key}")[0],
                "malformed",
                repr(bad_key),
            )
            self.assertFalse(_is_valid_base64_key(bad_key))
        # A bare CR or LF at either edge of the value is not legal FWS either:
        # the parser validates the p= value as published, so these records are
        # malformed rather than stripped into working keys.
        for edge in [
            "\r\n" + valid_key,
            valid_key + "\r\n",
            "\r" + valid_key,
            valid_key + "\r",
            "\n" + valid_key,
            valid_key + "\n",
        ]:
            self.assertFalse(_is_valid_base64_key(edge), repr(edge))
            self.assertEqual(
                _parse_dkim_record(f"v=DKIM1; p={edge}")[0], "malformed", repr(edge)
            )
        # Legal FWS padding at the edges still parses: SP/HTAB anywhere, and a
        # CRLF only where it folds, i.e. followed by SP or HTAB.
        for legal in [f" \t{valid_key}\t ", f"\r\n\t{valid_key}\r\n "]:
            self.assertTrue(_is_valid_base64_key(legal), repr(legal))
            self.assertEqual(
                _parse_dkim_record(f"v=DKIM1; p={legal}")[0], "active", repr(legal)
            )
        # Key containing non-FWS whitespace (e.g. \xa0 non-breaking space, \x0b vertical tab, \x0c form feed) -> malformed
        for bad_ws in ["\xa0", "\x0b", "\x0c"]:
            bad_key = valid_key[:10] + bad_ws + valid_key[10:]
            self.assertEqual(
                _parse_dkim_record(f"v=DKIM1; p={bad_key}")[0], "malformed"
            )
            self.assertFalse(_is_valid_base64_key(bad_key))

        # Non-base64 garbage -> malformed
        self.assertEqual(
            _parse_dkim_record("v=DKIM1; p=not-a-valid-base64-key!!!")[0], "malformed"
        )
        self.assertFalse(_is_valid_base64_key("not-a-valid-base64-key!!!"))

    def test_is_dmarc_record(self):
        """A DMARC record must begin with a v=DMARC1 tag."""
        self.assertTrue(_is_dmarc_record("v=DMARC1; p=reject"))
        self.assertTrue(_is_dmarc_record("v=DMARC1"))
        self.assertFalse(_is_dmarc_record("v=DMARC2; p=reject"))
        self.assertFalse(_is_dmarc_record("p=reject; v=DMARC1"))
        self.assertFalse(_is_dmarc_record("v=spf1 -all"))
        self.assertFalse(_is_dmarc_record(""))

    @patch("dns.resolver.Resolver.resolve")
    def test_query_txt_fallback_mechanism(self, mock_resolve):
        """Ensure standard resolver timeouts trigger the public 1.1.1.1/8.8.8.8 fallback."""
        # First call raises a Timeout; second call (fallback) succeeds
        mock_resolve.side_effect = [
            dns.resolver.Timeout(),
            [MagicMock(strings=[b"fallback-record"])],
        ]

        records, failed = _query_txt("example.com")
        self.assertFalse(failed)
        self.assertIn("fallback-record", records)
        self.assertEqual(mock_resolve.call_count, 2)

    @patch("dns.resolver.Resolver.resolve")
    def test_discover_dynamic_selectors_google_mx(self, mock_resolve):
        """Verify that discovering a Google MX server appends relevant target selectors."""
        mock_mx = MagicMock()
        mock_mx.exchange = "aspmx.l.google.com."
        mock_resolve.return_value = [mock_mx]

        selectors = _discover_dynamic_selectors("example.com")

        # Check that specific corporate signature keys are added dynamically
        self.assertIn("20161025", selectors)
        self.assertIn("20230601", selectors)

    @patch("tools.email_security_tool._query_txt")
    @patch("tools.email_security_tool._discover_dynamic_selectors")
    @patch("tools.email_security_tool.is_valid_domain", return_value=True)
    def test_perfect_score_scenario_openai(self, mock_valid, mock_discover, mock_query):
        """Verify an optimal setup scores 100% ('Excellent') with no recommendations."""
        mock_discover.return_value = []

        # Mocking endpoints sequentially:
        # 1. Apex Domain TXT (SPF lookup)
        # 2. _dmarc sub-domain TXT
        # 3. DKIM checks (simulating one match on 'default')
        def side_effect_query(name):
            if name == "openai.com":
                return ["v=spf1 -all"], False
            elif name == "_dmarc.openai.com":
                return ["v=DMARC1; p=reject; rua=mailto:dmarc@openai.com"], False
            elif "default._domainkey.openai.com" in name:
                return ["v=DKIM1; p=MIIBIjANBgkqhkiG9w0BAQFAAOE"], False
            return [], False

        mock_query.side_effect = side_effect_query

        result = email_security_check("openai.com")

        self.assertTrue(result["success"])
        self.assertEqual(result["security_score"], "100%")
        self.assertEqual(result["rating"], "Excellent")
        self.assertEqual(len(result["recommendations"]), 0)
        self.assertEqual(result["dkim"]["found_selectors"], ["default"])

    @patch("tools.email_security_tool._query_txt")
    @patch("tools.email_security_tool._discover_dynamic_selectors")
    @patch("tools.email_security_tool.is_valid_domain", return_value=True)
    def test_partial_score_scenario_github(self, mock_valid, mock_discover, mock_query):
        """Verify that softfail and quarantine settings pull down scores accurately."""
        mock_discover.return_value = []

        def side_effect_query(name):
            if name == "github.com":
                return ["v=spf1 ~all"], False
            elif name == "_dmarc.github.com":
                return ["v=DMARC1; p=quarantine; rua=mailto:dmarc@github.com"], False
            elif "default._domainkey.github.com" in name:
                return ["v=DKIM1; p=MIIB"], False
            return [], False

        mock_query.side_effect = side_effect_query

        result = email_security_check("github.com")

        # Math: SPF(20) + DMARC(25) + DKIM(35) = 80%
        self.assertEqual(result["security_score"], "80%")
        self.assertEqual(result["rating"], "Good")
        self.assertIn(
            "SPF uses softfail (~all) — consider a hard fail (-all) for stronger protection",
            result["recommendations"],
        )
        self.assertIn(
            "DMARC policy is 'quarantine' — failing mail goes to spam.",
            result["recommendations"],
        )

    @patch("tools.email_security_tool._query_txt")
    @patch("tools.email_security_tool._discover_dynamic_selectors")
    @patch("tools.email_security_tool.is_valid_domain", return_value=True)
    def test_missing_rua_tag_deduction(self, mock_valid, mock_discover, mock_query):
        """Ensure omitting the 'rua' visibility reporting tag deducts 5 points from DMARC."""
        mock_discover.return_value = []

        def side_effect_query(name):
            if name == "test.com":
                return ["v=spf1 -all"], False
            elif name == "_dmarc.test.com":
                return ["v=DMARC1; p=reject"], False  # Missing rua=
            return [], False  # DKIM absent

        mock_query.side_effect = side_effect_query

        result = email_security_check("test.com")

        # Math: SPF(30) + DMARC(35 - 5 deduction = 30) + DKIM(0) = 60%
        self.assertEqual(result["security_score"], "60%")
        self.assertEqual(result["rating"], "Fair")
        self.assertIn("DMARC has no rua= reporting address.", result["recommendations"])

    @patch("tools.email_security_tool._query_txt")
    @patch("tools.email_security_tool._discover_dynamic_selectors")
    @patch("tools.email_security_tool.is_valid_domain", return_value=True)
    def test_empty_rua_tag_deduction(self, mock_valid, mock_discover, mock_query):
        """An empty rua= tag is not a configured reporting destination."""
        mock_discover.return_value = []

        def side_effect_query(name):
            if name == "test.com":
                return ["v=spf1 -all"], False
            elif name == "_dmarc.test.com":
                return ["v=DMARC1; p=reject; rua="], False  # Empty rua=
            return [], False

        mock_query.side_effect = side_effect_query

        result = email_security_check("test.com")

        # Same -5 deduction as a missing rua tag
        self.assertEqual(result["security_score"], "60%")
        self.assertIn(
            "DMARC has an empty rua= tag with no reporting address.",
            result["recommendations"],
        )

    @patch("tools.email_security_tool._query_txt")
    @patch("tools.email_security_tool._discover_dynamic_selectors")
    @patch("tools.email_security_tool.is_valid_domain", return_value=True)
    def test_multiple_spf_records_invalid(self, mock_valid, mock_discover, mock_query):
        """Multiple SPF records are flagged invalid and all records are preserved."""
        mock_discover.return_value = []

        def side_effect_query(name):
            if name == "test.com":
                return ["v=spf1 -all", "v=spf1 ~all"], False
            elif name == "_dmarc.test.com":
                return ["v=DMARC1; p=reject; rua=mailto:dmarc@test.com"], False
            elif "default._domainkey.test.com" in name:
                return ["v=DKIM1; p=MIIB"], False
            return [], False

        mock_query.side_effect = side_effect_query

        result = email_security_check("test.com")

        spf = result["spf"]
        self.assertTrue(spf["found"])
        self.assertFalse(spf["valid"])
        self.assertIsNone(spf["record"])
        self.assertIsNone(spf["policy"])
        self.assertEqual(spf["records"], ["v=spf1 -all", "v=spf1 ~all"])
        self.assertTrue(
            any("Multiple SPF records" in r for r in result["recommendations"])
        )
        # Math: SPF(0) + DMARC(35) + DKIM(35) = 70%
        self.assertEqual(result["security_score"], "70%")

    @patch("tools.email_security_tool._query_txt")
    @patch("tools.email_security_tool._discover_dynamic_selectors")
    @patch("tools.email_security_tool.is_valid_domain", return_value=True)
    def test_multiple_dmarc_records_invalid(
        self, mock_valid, mock_discover, mock_query
    ):
        """Multiple DMARC records are flagged ambiguous and all records are preserved."""
        mock_discover.return_value = []

        def side_effect_query(name):
            if name == "test.com":
                return ["v=spf1 -all"], False
            elif name == "_dmarc.test.com":
                return ["v=DMARC1; p=reject", "v=DMARC1; p=none"], False
            elif "default._domainkey.test.com" in name:
                return ["v=DKIM1; p=MIIB"], False
            return [], False

        mock_query.side_effect = side_effect_query

        result = email_security_check("test.com")

        dmarc = result["dmarc"]
        self.assertTrue(dmarc["found"])
        self.assertFalse(dmarc["valid"])
        self.assertIsNone(dmarc["record"])
        self.assertIsNone(dmarc["policy"])
        self.assertEqual(dmarc["records"], ["v=DMARC1; p=reject", "v=DMARC1; p=none"])
        self.assertTrue(
            any("Multiple DMARC records" in r for r in result["recommendations"])
        )
        # Math: SPF(30) + DMARC(0) + DKIM(35) = 65%
        self.assertEqual(result["security_score"], "65%")

    @patch("tools.email_security_tool._query_txt")
    @patch("tools.email_security_tool._discover_dynamic_selectors")
    @patch("tools.email_security_tool.is_valid_domain", return_value=True)
    def test_invalid_dmarc_policy_value(self, mock_valid, mock_discover, mock_query):
        """A p= value outside none/quarantine/reject is reported invalid."""
        mock_discover.return_value = []

        def side_effect_query(name):
            if name == "test.com":
                return ["v=spf1 -all"], False
            elif name == "_dmarc.test.com":
                return ["v=DMARC1; p=banana; rua=mailto:dmarc@test.com"], False
            return [], False

        mock_query.side_effect = side_effect_query

        result = email_security_check("test.com")

        self.assertTrue(result["dmarc"]["found"])
        self.assertFalse(result["dmarc"]["valid"])
        self.assertEqual(result["dmarc"]["policy"], "invalid")
        self.assertTrue(any("p=banana" in r for r in result["recommendations"]))

    @patch("tools.email_security_tool._query_txt")
    @patch("tools.email_security_tool._discover_dynamic_selectors")
    @patch("tools.email_security_tool.is_valid_domain", return_value=True)
    def test_missing_dmarc_policy_tag(self, mock_valid, mock_discover, mock_query):
        """A DMARC record without p= defaults to 'none' but gets a recommendation."""
        mock_discover.return_value = []

        def side_effect_query(name):
            if name == "test.com":
                return ["v=spf1 -all"], False
            elif name == "_dmarc.test.com":
                return ["v=DMARC1; rua=mailto:dmarc@test.com"], False  # Missing p=
            return [], False

        mock_query.side_effect = side_effect_query

        result = email_security_check("test.com")

        self.assertTrue(result["dmarc"]["valid"])
        self.assertEqual(result["dmarc"]["policy"], "none")
        self.assertTrue(any("no 'p=' tag" in r for r in result["recommendations"]))

    @patch("tools.email_security_tool._query_txt")
    @patch("tools.email_security_tool._discover_dynamic_selectors")
    @patch("tools.email_security_tool.is_valid_domain", return_value=True)
    def test_dkim_revoked_selector(self, mock_valid, mock_discover, mock_query):
        """A selector with an empty p= key is reported as revoked, not active."""
        mock_discover.return_value = []

        def side_effect_query(name):
            if name == "test.com":
                return ["v=spf1 -all"], False
            elif name == "_dmarc.test.com":
                return ["v=DMARC1; p=reject; rua=mailto:dmarc@test.com"], False
            elif "selector1._domainkey.test.com" in name:
                return ["v=DKIM1; p="], False  # Revoked key
            return [], False

        mock_query.side_effect = side_effect_query

        result = email_security_check("test.com")

        dkim = result["dkim"]
        self.assertFalse(dkim["found"])
        self.assertEqual(dkim["found_selectors"], [])
        self.assertEqual(dkim["revoked_selectors"], ["selector1"])
        self.assertEqual(dkim["malformed_selectors"], [])
        self.assertTrue(any("revoked" in r for r in result["recommendations"]))
        # Math: SPF(30) + DMARC(35) + DKIM(0) = 65%
        self.assertEqual(result["security_score"], "65%")

    @patch("tools.email_security_tool._query_txt")
    @patch("tools.email_security_tool._discover_dynamic_selectors")
    @patch("tools.email_security_tool.is_valid_domain", return_value=True)
    def test_dkim_malformed_selector(self, mock_valid, mock_discover, mock_query):
        """A DKIM-intended record that fails parsing is reported as malformed."""
        mock_discover.return_value = []

        def side_effect_query(name):
            if name == "test.com":
                return ["v=spf1 -all"], False
            elif name == "_dmarc.test.com":
                return ["v=DMARC1; p=reject; rua=mailto:dmarc@test.com"], False
            elif "google._domainkey.test.com" in name:
                return ["v=DKIM1; k=rsa"], False  # Missing required p= tag
            return [], False

        mock_query.side_effect = side_effect_query

        result = email_security_check("test.com")

        dkim = result["dkim"]
        self.assertFalse(dkim["found"])
        self.assertEqual(dkim["found_selectors"], [])
        self.assertEqual(dkim["revoked_selectors"], [])
        self.assertEqual(dkim["malformed_selectors"], ["google"])
        self.assertTrue(any("malformed" in r for r in result["recommendations"]))

    @patch("tools.email_security_tool._query_txt")
    @patch("tools.email_security_tool._discover_dynamic_selectors")
    @patch("tools.email_security_tool.is_valid_domain", return_value=True)
    def test_dkim_unrelated_txt_ignored(self, mock_valid, mock_discover, mock_query):
        """TXT records without DKIM tags do not produce DKIM findings."""
        mock_discover.return_value = []

        def side_effect_query(name):
            if name == "test.com":
                return ["v=spf1 -all"], False
            elif name == "_dmarc.test.com":
                return ["v=DMARC1; p=reject; rua=mailto:dmarc@test.com"], False
            elif "default._domainkey.test.com" in name:
                return ["some unrelated verification=token"], False
            return [], False

        mock_query.side_effect = side_effect_query

        result = email_security_check("test.com")

        dkim = result["dkim"]
        self.assertFalse(dkim["found"])
        self.assertEqual(dkim["found_selectors"], [])
        self.assertEqual(dkim["revoked_selectors"], [])
        self.assertEqual(dkim["malformed_selectors"], [])
        # Best-effort wording must not claim DKIM is definitively absent
        self.assertTrue(
            any("may still be configured" in r for r in result["recommendations"])
        )

    @patch("tools.email_security_tool._query_txt")
    @patch("tools.email_security_tool._discover_dynamic_selectors")
    @patch("tools.email_security_tool.is_valid_domain", return_value=True)
    def test_spf_missing_all_mechanism(self, mock_valid, mock_discover, mock_query):
        """An SPF record without 'all' or redirect= reports policy 'missing'."""
        mock_discover.return_value = []

        def side_effect_query(name):
            if name == "test.com":
                return ["v=spf1 include:_spf.google.com"], False
            elif name == "_dmarc.test.com":
                return ["v=DMARC1; p=reject; rua=mailto:dmarc@test.com"], False
            return [], False

        mock_query.side_effect = side_effect_query

        result = email_security_check("test.com")

        self.assertTrue(result["spf"]["found"])
        self.assertTrue(result["spf"]["valid"])
        self.assertEqual(result["spf"]["policy"], "missing")
        self.assertTrue(
            any("no 'all' mechanism" in r for r in result["recommendations"])
        )

    def test_organizational_domain_private_psl(self):
        """Private PSL suffixes such as github.io count as suffixes."""
        self.assertEqual(
            _organizational_domain("mail.customer.github.io"), "customer.github.io"
        )
        self.assertIsNone(_organizational_domain("github.io"))
        self.assertEqual(_organizational_domain("mail.example.co.uk"), "example.co.uk")

    def test_dmarc_exact_lookup_failure_is_not_absence(self):
        """A DNS failure on the exact name must not look like a missing record."""
        recommendations = []
        with patch(
            "tools.email_security_tool._query_txt", return_value=([], True)
        ) as mock_query:
            result = _check_dmarc("sub.example.com", recommendations)
        self.assertEqual(mock_query.call_count, 1)
        self.assertFalse(result["found"])
        self.assertFalse(result["valid"])
        self.assertIsNone(result["inherited_from"])
        self.assertTrue(any("DNS lookup timed out" in r for r in recommendations))
        self.assertFalse(any("DMARC not found" in r for r in recommendations))

    def test_dmarc_org_lookup_failure_is_not_absence(self):
        """A DNS failure during the org-domain fallback must not look like absence."""

        def fake(name):
            if name == "_dmarc.example.com":
                return [], True
            return [], False

        recommendations = []
        with patch("tools.email_security_tool._query_txt", side_effect=fake):
            result = _check_dmarc("sub.example.com", recommendations)
        self.assertFalse(result["found"])
        self.assertFalse(result["valid"])
        self.assertIsNone(result["inherited_from"])
        self.assertTrue(any("DNS lookup timed out" in r for r in recommendations))
        self.assertFalse(any("DMARC not found" in r for r in recommendations))

    def test_dmarc_ambiguous_inherited_records(self):
        """Two policy records at the org domain stay invalid and are all kept."""
        two = ["v=DMARC1; p=reject", "v=DMARC1; p=none"]
        with patch(
            "tools.email_security_tool._query_txt",
            side_effect=self._dns({"_dmarc.example.com": two}),
        ):
            result = _check_dmarc("sub.example.com", [])
        self.assertTrue(result["found"])
        self.assertFalse(result["valid"])
        self.assertIsNone(result["policy"])
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["inherited_from"], "example.com")
        self.assertEqual(result["records"], two)

    def test_dmarc_inherited_invalid_p_ignores_sp(self):
        """RFC 9989 §4.10.1: invalid p= must not let sp=reject set the policy."""
        rec = "v=DMARC1; p=invalid; sp=reject; rua=mailto:dmarc@example.com"
        with patch(
            "tools.email_security_tool._query_txt",
            side_effect=self._dns({"_dmarc.example.com": [rec]}),
        ):
            result = _check_dmarc("mail.example.com", [])
        self.assertTrue(result["found"])
        self.assertFalse(result["valid"])
        self.assertEqual(result["policy"], "invalid")
        self.assertNotEqual(result["policy"], "reject")
        self.assertEqual(result["score"], 10)
        self.assertEqual(result["inherited_from"], "example.com")

    def test_dmarc_inherited_invalid_p_without_valid_rua_scores_zero(self):
        """No valid rua means receivers apply no DMARC processing."""
        for rec in (
            "v=DMARC1; p=invalid; sp=reject",
            "v=DMARC1; p=invalid; sp=reject; rua=not-a-uri",
            "v=DMARC1; p=invalid; sp=reject; rua=mailto:<a@example.com>",
        ):
            with self.subTest(record=rec):
                with patch(
                    "tools.email_security_tool._query_txt",
                    side_effect=self._dns({"_dmarc.example.com": [rec]}),
                ):
                    result = _check_dmarc("mail.example.com", [])
                self.assertFalse(result["valid"])
                self.assertEqual(result["policy"], "invalid")
                self.assertEqual(result["score"], 0)
                self.assertEqual(result["inherited_from"], "example.com")

    def test_dmarc_inherited_invalid_sp_is_reported_invalid(self):
        """An invalid sp= on an inherited record is not silently accepted."""
        rec = "v=DMARC1; p=reject; sp=bogus; rua=mailto:dmarc@example.com"
        with patch(
            "tools.email_security_tool._query_txt",
            side_effect=self._dns({"_dmarc.example.com": [rec]}),
        ):
            result = _check_dmarc("mail.example.com", [])
        self.assertFalse(result["valid"])
        self.assertEqual(result["policy"], "invalid")
        self.assertEqual(result["score"], 10)

    def test_dmarc_inherited_valid_p_and_sp_none_still_passes(self):
        """Companion case: valid p=reject with sp=none stays valid."""
        rec = "v=DMARC1; p=reject; sp=none; rua=mailto:dmarc@example.com"
        with patch(
            "tools.email_security_tool._query_txt",
            side_effect=self._dns({"_dmarc.example.com": [rec]}),
        ):
            result = _check_dmarc("mail.example.com", [])
        self.assertTrue(result["valid"])
        self.assertEqual(result["policy"], "none")
        self.assertEqual(result["score"], 10)
        self.assertEqual(result["inherited_from"], "example.com")

    def test_has_valid_rua(self):
        """A rua entry is a URI optionally followed by a valid !size suffix."""
        self.assertTrue(_has_valid_rua("mailto:dmarc@example.com"))
        self.assertTrue(_has_valid_rua("mailto:dmarc@example.com!10m"))
        self.assertTrue(_has_valid_rua("https://example.com/r, mailto:a@example.com"))
        self.assertFalse(_has_valid_rua("mailto:dmarc@example.com!"))
        self.assertFalse(_has_valid_rua("mailto:dmarc@example.com!x"))
        self.assertFalse(_has_valid_rua("mailto:dmarc@example.com!10x"))
        self.assertFalse(_has_valid_rua("not-a-uri"))
        self.assertFalse(_has_valid_rua(""))

    def test_has_valid_rua_requires_uri_syntax(self):
        """Each entry must be an RFC 3986 URI with "," and "!" percent-encoded."""
        unreserved = string.ascii_letters + string.digits + "-._~"
        sub_delims = "$&'()*+;="  # "!" and "," must be percent-encoded
        pchar = unreserved + sub_delims + ":@"
        # Each template puts one character inside one URI component; "/", "?"
        # and "#" may also end the component and start a later one.
        allowed = {
            "mailto:a{}@example.com": pchar + "/?#",  # path segment
            "https://a{}b@example.com/r": unreserved + sub_delims + ":/?#",  # userinfo
            "https://u@ex{}ample.com/r": unreserved + sub_delims + "/?#",  # reg-name
            "https://u@example.com:8{}/r": string.digits + "/?#",  # port
            "mailto:a@example.com?x{}y": pchar + "/?#",  # query
            "mailto:a@example.com#x{}y": pchar + "/?",  # fragment
            "https://[v7.a{}b]/r": unreserved + sub_delims + ":",  # IPvFuture
        }
        # "," is the list separator, so "mailto:a," alone would be a valid entry.
        chars = [chr(i) for i in range(0x80) if chr(i) != ","] + ["\u00e9"]
        wrong = [
            template.format(c)
            for template, ok in allowed.items()
            for c in chars
            if _has_valid_rua(template.format(c)) != (c in ok)
        ]
        self.assertEqual(wrong, [])
        wrong = [
            c + d
            for c in string.printable
            for d in string.printable
            if _has_valid_rua(f"mailto:a%{c}{d}@example.com")
            != (c in string.hexdigits and d in string.hexdigits)
        ]
        self.assertEqual(wrong, [])
        for rua in (
            "mailto:<a@example.com>",
            "mailto:<a@example.com>!10m",
            'mailto:a"b@example.com',
            "https://ex{am}ple.com/r",
            "mailto:%zz@example.com",
            "mailto:a%2@example.com",
            "mailto:a@example.com%",
            "mailto:<a@example.com>, https://ex{am}ple.com/r",
            "https://ex[am]ple.com/r",
            "https://example.com:http/r",
            "mailto:a@example.com#x#y",
            "mailto:a@example.com?x#y#z",
            "http://a@b@c/r",
            "https://example.com/r#f[x]",
            "mailto:a@b.co]",
            "https://[2001:db8:::1]/r",
            "https://[1:2:3:4:5:6:7:8:9]/r",
            "https://[192.0.2.1]/r",
            "https://[::ffff:192.0.2.256]/r",
            "mailto:",
            "mailto:!10m",
            "mailto:a@example.com!10mk",
            "https://[v1.]/r",
            "1x:a@example.com",
            "mailto:a@example.com!10m!20m",
        ):
            with self.subTest(rua=rua):
                self.assertFalse(_has_valid_rua(rua))
        for rua in (
            "mailto:dmarc+rua@example.com",
            "mailto:a%2Cb@example.com",
            "mailto:a%2cb%21c@example.com!10m",
            "mailto:a@example.com?subject=DMARC%20report",
            "mailto:a@example.com!10M",
            "mailto:a@example.com!1t",
            "x-a+b.c:foo@example.com",
            "https://example.com/r?x=1&y=2",
            "https://u@example.com:8443/r",
            "https://[2001:db8::1]/r?x=1#f",
            "https://[::ffff:192.0.2.1]/r",
            "https://[v7.a:b]/r",
            "https://[V1.x]/r",
            "https://[vF.x]/r",
            "x:/p",
            "x:/",
            "https://a/b/c",
            "https://example.com/",
            "https://a:/r",
            "https://u:p@x/r",
            "x:a?b/c",
            "x:a#b?c",
            "x:///r",
            "mailto:?to=dmarc@example.com",
            "mailto:?to=dmarc@example.com!10m",
            "x:?q#f",
            "x:#f",
            "mailto:a@example.com , \tmailto:b@example.com",
            "mailto:<a@example.com>, mailto:b@example.com",
        ):
            with self.subTest(rua=rua):
                self.assertTrue(_has_valid_rua(rua))

    def test_has_valid_rua_ipv6_host_matches_ipaddress(self):
        """An IPv6 host is valid exactly when the stdlib parses it."""

        def is_ipv6(text):
            try:
                ipaddress.IPv6Address(text)
            except ValueError:
                return False
            return True

        candidates = []
        # Up to 9 groups on each side of "::" (or none), with an optional IPv4
        # tail that is valid, has a leading-zero octet, or has 3 or 2 octets.
        for tail in ("", "192.0.2.1", "255.249.0.1", "192.0.2.01", "192.0.2", "192.0"):
            for left in range(10):
                for right in range(10):
                    head = ["AbCe"] * left
                    rest = ["1"] * right + ([tail] if tail else [])
                    candidates.append(":".join(head) + "::" + ":".join(rest))
                candidates.append(":".join(["AbCe"] * left + ([tail] if tail else [])))
        # One group of each width from empty to five hex digits.
        for group in ("", "f", "ff", "fff", "ffff", "fffff"):
            candidates += [f"{group}::1", f"1::{group}", f"1:2:3:4:5:6:7:{group}"]
        wrong = [
            text
            for text in candidates
            if _has_valid_rua(f"https://[{text}]/r") != is_ipv6(text)
        ]
        self.assertEqual(wrong, [])

    def test_dmarc_direct_invalid_sp_is_reported_invalid(self):
        """An invalid sp= is rejected on a domain's own record too."""
        rec = "v=DMARC1; p=reject; sp=bogus; rua=mailto:dmarc@example.com"
        with patch(
            "tools.email_security_tool._query_txt",
            side_effect=self._dns({"_dmarc.example.com": [rec]}),
        ):
            result = _check_dmarc("example.com", [])
        self.assertTrue(result["found"])
        self.assertFalse(result["valid"])
        self.assertEqual(result["policy"], "invalid")
        self.assertEqual(result["score"], 10)
        self.assertIsNone(result["inherited_from"])

    def test_dmarc_invalid_policy_malformed_rua_suffix_scores_zero(self):
        """A malformed !size suffix is not a valid rua, so no DMARC processing."""
        for rua in ("mailto:dmarc@example.com!", "mailto:dmarc@example.com!bogus"):
            rec = f"v=DMARC1; p=invalid; rua={rua}"
            with self.subTest(rua=rua):
                with patch(
                    "tools.email_security_tool._query_txt",
                    side_effect=self._dns({"_dmarc.example.com": [rec]}),
                ):
                    result = _check_dmarc("example.com", [])
                self.assertFalse(result["valid"])
                self.assertEqual(result["policy"], "invalid")
                self.assertEqual(result["score"], 0)

    def test_dmarc_invalid_policy_valid_rua_suffix_scores_ten(self):
        """A valid !size suffix still counts as a valid rua."""
        rec = "v=DMARC1; p=invalid; rua=mailto:dmarc@example.com!10m"
        with patch(
            "tools.email_security_tool._query_txt",
            side_effect=self._dns({"_dmarc.example.com": [rec]}),
        ):
            result = _check_dmarc("example.com", [])
        self.assertFalse(result["valid"])
        self.assertEqual(result["policy"], "invalid")
        self.assertEqual(result["score"], 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
