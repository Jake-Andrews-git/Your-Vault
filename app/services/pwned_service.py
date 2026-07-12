# # HaveIBeenPwned Pwned Passwords integration using k-anonymity.
#
# ## Privacy guarantees
# ------------------
# - The password is SHA-1 hashed **locally**; no plaintext ever leaves the server.
# - Only the first 5 hex characters of the hash (the *prefix*) are sent to the
#   HIBP Range API https://api.pwnedpasswords.com/range/{prefix}.
# - The API returns all known suffixes that share the same prefix.  The remaining
#   suffix comparison is performed locally, so HIBP never learns the full hash.
#
# ## Caching
# -------
# - Prefix results are cached in-memory with a 24-hour TTL to reduce repeated
#   outbound requests for the same prefix.
#
# ## Failure behaviour
# -----------------
# - When the HIBP service is unreachable (network error, timeout, non-2xx),
#   ``PwnedServiceUnavailableError`` is raised.
# - **Registration / password change** routes treat this as fail-closed (503).
# - **Password health dashboard** treats this as fail-open: affected items are
#   marked with ``compromised=None`` (unknown) and a warning banner is shown.
#


from __future__ import annotations

import hashlib
import time

import httpx

from app.core.config import get_settings

_RANGE_URL = "https://api.pwnedpasswords.com/range/"
_CACHE: dict[str, tuple[float, dict[str, int]]] = {}
_CACHE_TTL = 86400  # 24 hours


class PwnedServiceUnavailableError(Exception):
    """Raised when the HIBP API cannot be reached or returns a non-2xx status."""

def _sha1_hex(password: str) -> str:
    # Return the uppercase hex SHA-1 digest of *password*.
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def _get_cached(prefix: str) -> dict[str, int] | None:
    # Return cached suffix->count map for *prefix*, or ``None`` if expired/missing."""
    entry = _CACHE.get(prefix)
    if entry is None:
        return None
    ts, data = entry
    if time.monotonic() - ts > _CACHE_TTL:
        del _CACHE[prefix]
        return None
    return data


def _set_cache(prefix: str, data: dict[str, int]) -> None:
    _CACHE[prefix] = (time.monotonic(), data)


def _parse_response(text: str) -> dict[str, int]:
    # Parse the HIBP range-API plain-text response into a suffix->count dict.
    results: dict[str, int] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        suffix, _, count = line.partition(":")
        results[suffix.upper()] = int(count)
    return results


def check_password_pwned(password: str) -> int:
    # Check whether *password* has appeared in known data breaches.
    #
    # Returns the breach count (0 means not found).
    #
    # The check uses the HIBP Pwned Passwords *k-anonymity Range API*:
    # 1. SHA-1 hash the password locally.
    # 2. Send only the first 5 hex chars (*prefix*) to the API.
    # 3. Compare the remaining suffix locally against the returned set.
    #
    # Raises ``PwnedServiceUnavailableError`` if the API cannot be reached.
    #
    settings = get_settings()
    if not settings.pwned_passwords_enabled:
        return 0

    sha1 = _sha1_hex(password)
    prefix, suffix = sha1[:5], sha1[5:]

    cached = _get_cached(prefix)
    if cached is not None:
        return cached.get(suffix, 0)

    try:
        resp = httpx.get(
            f"{_RANGE_URL}{prefix}",
            timeout=settings.pwned_timeout_seconds,
            headers={"User-Agent": "YourVault-PasswordCheck"},
        )
        resp.raise_for_status()
    except (httpx.HTTPError, httpx.TimeoutException) as exc:
        raise PwnedServiceUnavailableError("Password breach check unavailable") from exc

    data = _parse_response(resp.text)
    _set_cache(prefix, data)
    return data.get(suffix, 0)
