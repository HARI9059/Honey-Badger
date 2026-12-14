from honeybadger.scope import ScopeManager
from honeybadger.checks.cors import check_cors


def test_flags_credentialed_origin_reflection(mock_server):
    sm = ScopeManager({"allowed_domains": ["127.0.0.1"]})
    result = check_cors(f"{mock_server}/account/settings", sm)
    assert result["flagged"] is True
    assert result["acac"] == "true"


def test_does_not_flag_safe_wildcard_cors(mock_server):
    sm = ScopeManager({"allowed_domains": ["127.0.0.1"]})
    result = check_cors(f"{mock_server}/user/me", sm)
    assert result["flagged"] is False
    assert result["acao"] == "*"
