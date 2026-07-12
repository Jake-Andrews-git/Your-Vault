from __future__ import annotations

import secrets
import string

UPPER = string.ascii_uppercase
LOWER = string.ascii_lowercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{}:;,.?"


def generate_password(
    length: int = 20,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    groups: list[str] = []
    if use_upper:
        groups.append(UPPER)
    if use_lower:
        groups.append(LOWER)
    if use_digits:
        groups.append(DIGITS)
    if use_symbols:
        groups.append(SYMBOLS)

    if not groups:
        raise ValueError("At least one character group must be enabled")
    if length < len(groups):
        raise ValueError(
            f"Length must be at least {len(groups)} to include one character from each enabled group"
        )

    required = [secrets.choice(group) for group in groups]
    pool = "".join(groups)
    remaining = [secrets.choice(pool) for _ in range(length - len(required))]

    chars = required + remaining
    rng = secrets.SystemRandom()
    rng.shuffle(chars)

    return "".join(chars)
