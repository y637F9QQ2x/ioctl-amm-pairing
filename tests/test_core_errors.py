"""Tests for the core exception types."""

from __future__ import annotations

import pytest

from ioctl_amm_pairing.core.errors import AmmError, LimitError, ParseError


def test_parse_error_is_an_amm_error_and_value_error():
    exc = ParseError("bad")
    assert isinstance(exc, AmmError)
    assert isinstance(exc, ValueError)
    assert str(exc) == "bad"
    assert exc.where is None and exc.reason == "bad"


def test_parse_error_prefixes_the_location():
    exc = ParseError("must be a list", "call_sites")
    assert str(exc) == "call_sites: must be a list"
    assert exc.where == "call_sites" and exc.reason == "must be a list"


def test_limit_error_is_an_amm_error():
    exc = LimitError("too big")
    assert isinstance(exc, AmmError)
    assert not isinstance(exc, ValueError)
    assert str(exc) == "too big"


def test_errors_can_be_raised_and_caught_as_the_base():
    with pytest.raises(AmmError):
        raise ParseError("x")
    with pytest.raises(AmmError):
        raise LimitError("y")
