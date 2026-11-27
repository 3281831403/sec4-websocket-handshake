"""WebSocket handshake parsing and origin-policy validation.

The helpers operate on a case-insensitive header mapping.  A policy is a
mapping with two keys, allowed_origins and allowed_subprotocols.

Security rules enforced here:

* Origins are compared against the allowlist *exactly* (scheme, host and
  port).  A host-prefix match is never enough, so an attacker-controlled
  subdomain or a look-alike host cannot pass.  A missing origin is rejected.
* The upgrade request must carry ``Upgrade: websocket`` and a
  ``Connection`` header that includes the ``upgrade`` token.
* ``Sec-WebSocket-Key`` must decode to the 16-byte nonce defined by
  RFC 6455, and the accept value is ``SHA-1(key + GUID)`` per the spec.
* A negotiated subprotocol must be present in the allowlist.
* Cross-origin handshakes carrying credentials (cookies or authorization)
  are always refused.
* Batch validation judges every request on its own headers.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Iterable, Mapping
from typing import Any

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# Default ports per RFC 6454 section 4: they are omitted from a serialized
# origin so that "wss://host:443" equals "wss://host:443".
_DEFAULT_PORTS = {"http": "80", "https": "443", "ws": "80", "wss": "443"}


def _items(value: Any) -> list[str]:
    """Return an iterable policy value as a list without splitting strings."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        return [str(item) for item in value]
    try:
        return [str(item) for item in value]
    except TypeError:
        return [str(value)]


def _header(headers: Any, name: str) -> str:
    """Look up a header without depending on the caller's key casing."""
    if not headers:
        return ""

    target = name.lower()
    source = headers.items() if isinstance(headers, Mapping) else headers
    try:
        pairs = iter(source)
    except TypeError:
        return ""

    values: list[str] = []
    for pair in pairs:
        try:
            key, value = pair
        except (TypeError, ValueError):
            continue
        if not isinstance(key, str) or key.lower() != target:
            continue
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            values.extend(str(item) for item in value)
        else:
            values.append(str(value))
    return ", ".join(values).strip()


def _tokens(value: Any) -> list[str]:
    """Split a comma-separated header into normalized lowercase tokens.

    Lists and tuples are treated as already-split header repetitions rather
    than stringified, so multi-value header mappings keep working.
    """
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        parts = [str(item) for item in value]
    else:
        parts = str(value).split(",")
    return [token for part in parts for token in [part.strip().lower()] if token]


def _normalize_origin(value: Any) -> str:
    """Serialize an origin to its RFC 6454 scheme://host[:port] form.

    The result is lowercased and default ports are dropped so equivalent
    origins compare equal.  Input that carries no scheme is normalized by
    host and port only.
    """
    text = str(value).strip()
    if not text:
        return ""

    if "://" in text:
        scheme, remainder = text.split("://", 1)
        scheme = scheme.strip().lower()
    else:
        scheme, remainder = "", text

    # Drop any userinfo component before the host.
    if "@" in remainder:
        remainder = remainder.rsplit("@", 1)[1]
    # The origin ends at the first path/query delimiter.
    remainder = remainder.split("/", 1)[0].split("?", 1)[0]

    if remainder.startswith("["):
        # IPv6 literal: the bracket group is the host, port follows the ].
        closing = remainder.find("]")
        if closing == -1:
            host, port = remainder, ""
        else:
            host = remainder[: closing + 1]
            tail = remainder[closing + 1 :]
            port = tail[1:] if tail.startswith(":") else ""
    else:
        host, sep, port = remainder.partition(":")
        if not sep:
            port = ""

    host = host.lower()
    port = port.strip()
    if scheme and port == _DEFAULT_PORTS.get(scheme):
        port = ""

    if not host:
        return ""
    if scheme:
        return f"{scheme}://{host}" + (f":{port}" if port else "")
    return host + (f":{port}" if port else "")


def _subprotocols(headers: Any) -> list[str]:
    """All subprotocol tokens offered by the client, in request order."""
    return _tokens(_header(headers, "sec-websocket-protocol"))


def parse_handshake(headers: Any) -> dict[str, str]:
    """Parse the WebSocket upgrade headers into normalized fields."""
    return {
        "upgrade": _header(headers, "upgrade").lower(),
        "connection": _header(headers, "connection").lower(),
        "key": _header(headers, "sec-websocket-key").strip(),
        "origin": _normalize_origin(_header(headers, "origin")),
        "subprotocol": next(iter(_subprotocols(headers)), ""),
    }


def check_origin(origin: Any, allowed: Any) -> bool:
    """Return whether the request origin is accepted by the policy.

    Matching is exact against the normalized allowlist: an empty origin and
    any host that merely shares a prefix with an allowlisted entry are
    refused.
    """
    candidate = _normalize_origin(origin)
    if not candidate:
        return False
    return candidate in {
        normalized
        for item in _items(allowed)
        if (normalized := _normalize_origin(item))
    }


def check_upgrade(headers: Any) -> bool:
    """Return whether the request is a valid WebSocket protocol upgrade.

    Both the ``Upgrade`` header (must be exactly ``websocket``) and the
    ``Connection`` header (must advertise the ``upgrade`` token, possibly
    alongside other tokens such as ``keep-alive``) have to check out.
    """
    upgrade_ok = _tokens(_header(headers, "upgrade")) == ["websocket"]
    connection_ok = "upgrade" in _tokens(_header(headers, "connection"))
    return upgrade_ok and connection_ok


def check_key(key: Any) -> bool:
    """Return whether the client key is the required 16-byte nonce."""
    if not isinstance(key, str):
        return False
    raw = key.strip()
    if not raw:
        return False
    try:
        decoded = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError, TypeError):
        return False
    return len(decoded) == 16


def accept_value(key: Any) -> str:
    """Build the Sec-WebSocket-Accept value for a client key.

    Per RFC 6455 section 4.2.2 the digest is SHA-1 over the client key
    concatenated with the fixed GUID, in that order.
    """
    text = key.strip() if isinstance(key, str) else str(key).strip()
    digest = hashlib.sha1((text + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def check_subprotocol(requested: Any, allowed: Any) -> bool:
    """Return whether at least one requested subprotocol is allowlisted.

    The offered value may be a single token or a comma-separated list;
    negotiation is possible only when at least one offered token is present
    in the allowlist.  No offer and an empty allowlist both fail.
    """
    offered = _tokens(requested)
    if not offered:
        return False
    options = {token.lower() for token in _items(allowed)}
    if not options:
        return False
    return any(token in options for token in offered)


def _has_credentials(headers: Any) -> bool:
    return bool(
        _header(headers, "authorization").strip()
        or _header(headers, "cookie").strip()
    )


def validate_handshake(headers: Any, policy: Any) -> list[str]:
    """Return the policy problems found in a single upgrade request."""
    rules = policy or {}
    parsed = parse_handshake(headers)
    allowed_origins = rules.get("allowed_origins", ())
    allowed_subprotocols = rules.get("allowed_subprotocols", ())

    origin_ok = check_origin(parsed["origin"], allowed_origins)

    issues: list[str] = []
    if not origin_ok:
        issues.append("origin")
    if not check_upgrade(headers):
        issues.append("upgrade")
    if not check_key(parsed["key"]):
        issues.append("key")

    offered = _subprotocols(headers)
    if offered and not check_subprotocol(offered, allowed_subprotocols):
        issues.append("subprotocol")

    # Credentials are only dangerous when the request is cross-origin;
    # same-origin requests may carry cookies or authorization headers.
    if not origin_ok and _has_credentials(headers):
        issues.append("credentials")
    return issues


def handshake_batch(requests: Iterable[Any], policy: Any) -> dict[str, Any]:
    """Validate a batch of upgrade requests, judging each independently."""
    accepted: list[int] = []
    rejected: list[int] = []
    results: list[dict[str, Any]] = []

    for index, headers in enumerate(requests):
        issues = validate_handshake(headers, policy)
        ok = not issues
        (accepted if ok else rejected).append(index)
        results.append({"index": index, "accepted": ok, "issues": issues})

    return {"accepted": accepted, "rejected": rejected, "results": results}
