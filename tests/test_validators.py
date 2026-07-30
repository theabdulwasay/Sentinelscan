import pytest

from sentinelscan.utils.validators import (
    ValidationError,
    is_valid_hostname,
    is_valid_ip,
    parse_port_range,
)


def test_valid_ip():
    assert is_valid_ip("192.168.1.1")
    assert is_valid_ip("::1")
    assert not is_valid_ip("999.999.999.999")
    assert not is_valid_ip("not-an-ip")


def test_valid_hostname():
    assert is_valid_hostname("example.com")
    assert is_valid_hostname("sub.example.co.uk")
    assert not is_valid_hostname("-bad.example.com")
    assert not is_valid_hostname("")


def test_parse_port_range_single_list():
    assert parse_port_range("22,80,443") == [22, 80, 443]


def test_parse_port_range_range():
    assert parse_port_range("1-5") == [1, 2, 3, 4, 5]


def test_parse_port_range_mixed():
    assert parse_port_range("1-3,80,443") == [1, 2, 3, 80, 443]


def test_parse_port_range_dedupes_and_sorts():
    assert parse_port_range("443,80,80,1-3") == [1, 2, 3, 80, 443]


def test_parse_port_range_invalid_range_raises():
    with pytest.raises(ValidationError):
        parse_port_range("100-50")


def test_parse_port_range_out_of_bounds_raises():
    with pytest.raises(ValidationError):
        parse_port_range("0-70000")


def test_parse_port_range_empty_raises():
    with pytest.raises(ValidationError):
        parse_port_range("")
