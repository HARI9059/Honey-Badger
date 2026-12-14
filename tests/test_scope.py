import pytest

from honeybadger.scope import ScopeManager


def test_requires_allowed_domains():
    with pytest.raises(ValueError):
        ScopeManager({})


def test_allows_matching_domain():
    sm = ScopeManager({"allowed_domains": ["*.example.com", "api.example.com"]})
    assert sm.is_in_scope("https://api.example.com/orders/1")
    assert sm.is_in_scope("https://sub.example.com/x")


def test_rejects_out_of_scope_domain():
    sm = ScopeManager({"allowed_domains": ["*.example.com"]})
    assert not sm.is_in_scope("https://evil.com/orders/1")


def test_explicit_blocklist_wins():
    sm = ScopeManager({
        "allowed_domains": ["*.example.com"],
        "out_of_scope_domains": ["staging.example.com"],
    })
    assert not sm.is_in_scope("https://staging.example.com/x")
    assert sm.is_in_scope("https://api.example.com/x")


def test_excluded_paths():
    sm = ScopeManager({
        "allowed_domains": ["api.example.com"],
        "excluded_paths": ["/admin/delete*"],
    })
    assert not sm.is_in_scope("https://api.example.com/admin/delete/1")
    assert sm.is_in_scope("https://api.example.com/admin/view/1")


def test_filter_urls_splits_in_and_out_of_scope():
    sm = ScopeManager({"allowed_domains": ["api.example.com"]})
    urls = ["https://api.example.com/a", "https://evil.com/b"]
    in_scope, rejected = sm.filter_urls(urls)
    assert in_scope == ["https://api.example.com/a"]
    assert rejected == ["https://evil.com/b"]
