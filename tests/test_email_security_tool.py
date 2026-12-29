from tools.email_security_tool import _has_valid_rua


def test_has_valid_rua_accepts_sp_and_htab_around_entry():
    assert _has_valid_rua(" mailto:a@example.com\t") is True
    assert _has_valid_rua("mailto:a@example.com, mailto:b@example.com") is True


def test_has_valid_rua_rejects_non_wsp_whitespace():
    assert _has_valid_rua("mailto:a@example.com\x0b") is False
    assert _has_valid_rua("\u00a0mailto:a@example.com") is False
    assert _has_valid_rua("mailto:a@example.com\n") is False
    assert _has_valid_rua("mailto:a@example.com\x1c") is False
