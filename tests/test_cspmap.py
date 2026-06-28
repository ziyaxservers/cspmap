import pytest

import cspmap as cm


# --- parse_csp -------------------------------------------------------------

def test_parse_csp_splits_directives():
    d = cm.parse_csp("default-src 'self'; script-src 'self' https://cdn.example.com")
    assert d["default-src"] == ["'self'"]
    assert d["script-src"] == ["'self'", "https://cdn.example.com"]


def test_parse_csp_lowercases_directive_names():
    assert "script-src" in cm.parse_csp("Script-Src 'self'")


def test_parse_csp_ignores_empty_segments():
    assert cm.parse_csp("default-src 'self';; ;") == {"default-src": ["'self'"]}


# --- host_of ---------------------------------------------------------------

@pytest.mark.parametrize("src", ["'self'", "'none'", "'unsafe-inline'",
                                 "'nonce-abc'", "'sha256-xyz'", "data:", "https:"])
def test_host_of_returns_none_for_keywords_and_schemes(src):
    assert cm.host_of(src) is None


def test_host_of_strips_scheme_port_and_path():
    assert cm.host_of("https://cdn.example.com:443/a/b") == "cdn.example.com"


def test_host_of_keeps_wildcard_host():
    assert cm.host_of("*.example.com") == "*.example.com"


# --- analyse ---------------------------------------------------------------

def test_analyse_collects_hosts():
    r = cm.analyse("default-src 'self'; script-src https://a.com https://b.com", False)
    assert r["directives"]["script-src"] == ["a.com", "b.com"]
    assert r["unique_hosts"] == ["a.com", "b.com"]


def test_analyse_flags_unsafe_inline():
    r = cm.analyse("script-src 'unsafe-inline'", False)
    assert any("unsafe-inline" in w for w in r["warnings"])


def test_analyse_flags_wildcard_and_http():
    r = cm.analyse("script-src *; img-src http://cdn.example.com", False)
    assert any("wildcard '*'" in w for w in r["warnings"])
    assert any("insecure http://" in w for w in r["warnings"])


def test_analyse_flags_missing_hardening_directives():
    r = cm.analyse("default-src 'self'", False)
    joined = " ".join(r["warnings"])
    assert "object-src" in joined and "base-uri" in joined and "frame-ancestors" in joined


def test_analyse_hardened_policy_has_no_hardening_warnings():
    policy = ("default-src 'self'; object-src 'none'; base-uri 'none'; "
              "frame-ancestors 'none'; script-src 'self'")
    r = cm.analyse(policy, False)
    assert r["warnings"] == []


def test_analyse_flags_data_source_in_script_src():
    r = cm.analyse("script-src data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; default-src 'self'", False)
    assert any("data:" in w for w in r["warnings"])


# --- CLI fail-on-warn ------------------------------------------------------

def test_fail_on_warn_exit_code():
    assert cm.main(["x", "-p", "script-src 'unsafe-inline'", "--fail-on-warn"]) == 1


def test_clean_policy_exit_zero():
    policy = ("default-src 'self'; object-src 'none'; base-uri 'none'; "
              "frame-ancestors 'none'; script-src 'self'")
    assert cm.main(["x", "-p", policy, "--fail-on-warn"]) == 0
