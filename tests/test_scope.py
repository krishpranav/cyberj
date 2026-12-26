import pytest

from cyberj.scope import Scope, extract_host, is_valid_target

pytestmark = pytest.mark.unit


def test_extract_host_from_url():
    assert extract_host("http://10.0.0.5:8080/path") == "10.0.0.5"


def test_extract_host_from_host_port():
    assert extract_host("example.com:443") == "example.com"


def test_extract_host_ipv6_bracket():
    assert extract_host("[::1]:80") == "::1"


def test_is_valid_target_accepts_ip_and_hostname():
    assert is_valid_target("10.0.0.1")
    assert is_valid_target("scanme.example.com")


def test_is_valid_target_rejects_garbage():
    assert not is_valid_target("not a host!!")
    assert not is_valid_target("")


def test_scope_exact_host():
    scope = Scope.from_targets(["10.0.0.5"])
    assert scope.is_in_scope("10.0.0.5")
    assert not scope.is_in_scope("10.0.0.6")


def test_scope_cidr_membership():
    scope = Scope.from_targets(["10.0.0.0/24"])
    assert scope.is_in_scope("10.0.0.200")
    assert scope.is_in_scope("http://10.0.0.200/admin")
    assert not scope.is_in_scope("10.0.1.1")


def test_hostname_not_resolved_against_cidr():
    scope = Scope.from_targets(["10.0.0.0/24"])
    assert not scope.is_in_scope("example.com")


def test_empty_scope_denies_everything():
    scope = Scope.from_targets([])
    assert scope.is_empty()
    assert not scope.is_in_scope("10.0.0.1")
