import pytest

from redclaw import scope


@pytest.mark.parametrize(
    "host", ["127.0.0.1", "127.0.0.53", "localhost", "LOCALHOST", "::1", "[::1]"]
)
def test_loopback_is_in_scope(host):
    scope.check(host)


@pytest.mark.parametrize("host", ["192.168.1.10", "10.0.0.5", "example.com", "0.0.0.0"])
def test_other_hosts_are_refused(host):
    with pytest.raises(scope.OutOfScopeError):
        scope.check(host)


def test_allow_list_admits_named_host():
    scope.check("192.168.1.10", allow=["192.168.1.10"])
    scope.check("gpu-box.lan", allow=["GPU-Box.lan"])


def test_allow_list_is_exact():
    with pytest.raises(scope.OutOfScopeError):
        scope.check("192.168.1.11", allow=["192.168.1.10"])
