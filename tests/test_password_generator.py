# Tests for password generator service (Iteration 9).

import string

import pytest

from app.services.password_generator_service import SYMBOLS, generate_password


def test_returns_requested_length():
    pw = generate_password(length=30)
    assert len(pw) == 30


def test_default_length_is_20():
    pw = generate_password()
    assert len(pw) == 20


def test_includes_upper():
    pw = generate_password(length=50)
    assert any(c in string.ascii_uppercase for c in pw)


def test_includes_lower():
    pw = generate_password(length=50)
    assert any(c in string.ascii_lowercase for c in pw)


def test_includes_digit():
    pw = generate_password(length=50)
    assert any(c in string.digits for c in pw)


def test_includes_symbol():
    pw = generate_password(length=50)
    assert any(c in SYMBOLS for c in pw)


def test_single_group_upper_only():
    pw = generate_password(length=10, use_upper=True, use_lower=False, use_digits=False, use_symbols=False)
    assert len(pw) == 10
    assert all(c in string.ascii_uppercase for c in pw)


def test_raises_on_all_disabled():
    with pytest.raises(ValueError, match="At least one"):
        generate_password(use_upper=False, use_lower=False, use_digits=False, use_symbols=False)


def test_raises_on_length_too_short():
    with pytest.raises(ValueError, match="Length must be at least"):
        generate_password(length=2, use_upper=True, use_lower=True, use_digits=True, use_symbols=True)


def test_outputs_differ():
    passwords = {generate_password() for _ in range(10)}
    assert len(passwords) > 1, "Generator should produce different outputs"


def test_minimum_length_equals_enabled_groups():
    pw = generate_password(length=4, use_upper=True, use_lower=True, use_digits=True, use_symbols=True)
    assert len(pw) == 4
    assert any(c in string.ascii_uppercase for c in pw)
    assert any(c in string.ascii_lowercase for c in pw)
    assert any(c in string.digits for c in pw)
    assert any(c in SYMBOLS for c in pw)
