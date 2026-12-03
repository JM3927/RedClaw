import pytest

from redclaw.versions import is_newer, release_of, semver_key


@pytest.mark.parametrize(
    ("newer", "older"),
    [
        ("0.1.34", "0.1.33"),
        ("0.1.100", "0.1.99"),
        ("v1.0.0", "0.9.9"),
        ("0.4.0", "0.4.0-ci1"),
        ("0.4.0-rc2", "0.4.0-rc1"),
        ("0.17.1", "0.4.0-ci1"),
        ("1.2", "1.1.9"),
    ],
)
def test_ordering(newer, older):
    assert is_newer(newer, older)
    assert not is_newer(older, newer)


def test_equal_versions_are_not_newer():
    assert not is_newer("0.1.33", "v0.1.33")
    assert semver_key("1.2") == semver_key("1.2.0")


def test_release_of_strips_prerelease_and_build():
    assert release_of("0.4.0-ci1") == "0.4.0"
    assert release_of("1.2.3+build.7") == "1.2.3"
    assert release_of("0.1.34") == "0.1.34"
