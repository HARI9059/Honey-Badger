from honeybadger.scope import ScopeManager
from honeybadger.auth import Identity
from honeybadger.checks.idor import check_idor


def test_flags_vulnerable_idor(mock_server):
    sm = ScopeManager({"allowed_domains": ["127.0.0.1"]})
    identity_a = Identity("a", headers={"Authorization": "Bearer TOKEN_A"})
    identity_b = Identity("b", headers={"Authorization": "Bearer TOKEN_B"})

    result = check_idor(f"{mock_server}/orders/1001", sm, identity_a, identity_b)

    assert result["in_scope"] is True
    assert result["status_a"] == 200
    assert result["status_b"] == 200
    assert result["flagged"] is True


def test_does_not_flag_protected_endpoint(mock_server):
    sm = ScopeManager({"allowed_domains": ["127.0.0.1"]})
    identity_a = Identity("a", headers={"Authorization": "Bearer TOKEN_A"})
    identity_b = Identity("b", headers={"Authorization": "Bearer TOKEN_B"})

    result = check_idor(f"{mock_server}/orders/2002", sm, identity_a, identity_b)

    assert result["status_b"] == 403
    assert result["flagged"] is False


def test_out_of_scope_url_is_skipped():
    sm = ScopeManager({"allowed_domains": ["127.0.0.1"]})
    identity_a = Identity("a")
    identity_b = Identity("b")

    result = check_idor("https://evil.com/orders/1", sm, identity_a, identity_b)

    assert result["in_scope"] is False
    assert result["flagged"] is False
    assert "not in configured scope" in result["reason"]
