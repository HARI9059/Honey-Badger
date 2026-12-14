from honeybadger.scope import ScopeManager
from honeybadger.auth import Identity
from honeybadger.checks.access_control import check_access_control


def test_flags_roles_that_should_not_have_access(mock_server):
    sm = ScopeManager({"allowed_domains": ["127.0.0.1"]})
    identities = {
        "admin": Identity("admin", headers={"Authorization": "Bearer ADMIN"}),
        "user": Identity("user", headers={"Authorization": "Bearer USER"}),
        "anonymous": Identity("anonymous"),
    }

    result = check_access_control(
        f"{mock_server}/admin/users", "GET", ["admin"], identities, sm
    )

    assert result["in_scope"] is True
    assert "user" in result["flagged_roles"]
    assert "anonymous" in result["flagged_roles"]
