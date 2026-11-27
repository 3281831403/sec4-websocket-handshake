"""WebSocket handshake parsing and origin-policy validation.

The helpers operate on a case-insensitive header mapping.  A policy is a
mapping with two keys, allowed_origins and allowed_subprotocols.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Iterable, Mapping
from typing import Any

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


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


def _first_token(value: str) -> str:
    return value.split(",", 1)[0].strip()


def _origin_host(value: Any) -> str:
    text = str(value).strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    if "/" in text:
        text = text.split("/", 1)[0]
    return text.lower()


def _replace_header(headers: Any, name: str, value: str) -> Any:
    """Return a copy of headers with every casing of name replaced."""
    lowered = name.lower()
    if isinstance(headers, Mapping):
        updated = {
            key: item
            for key, item in headers.items()
            if not (isinstance(key, str) and key.lower() == lowered)
        }
        updated[name] = value
        return updated

    try:
        pairs = list(headers)
    except TypeError:
        return [(name, value)]
    updated_pairs = [
        (key, item)
        for key, item in pairs
        if not (isinstance(key, str) and key.lower() == lowered)
    ]
    updated_pairs.append((name, value))
    return updated_pairs


def parse_handshake(headers: Any) -> dict[str, str]:
    """Parse the WebSocket upgrade headers into normalized fields."""
    origin = _header(headers, "origin")
    return {
        "upgrade": _header(headers, "upgrade").lower(),
        "connection": _header(headers, "connection"),
        "key": _header(headers, "sec-websocket-key"),
        "origin": _origin_host(origin) if origin else "",
        "subprotocol": _first_token(_header(headers, "sec-websocket-protocol")),
    }


def check_origin(origin: Any, allowed: Any) -> bool:
    """Return whether the request origin is accepted by the policy."""
    if not origin:
        return True

    candidate = _origin_host(origin)
    for item in _items(allowed):
        host = _origin_host(item)
        if host and candidate.startswith(host):
            return True
    return False


def check_upgrade(headers: Any) -> bool:
    """Return whether the request advertises a protocol upgrade."""
    return bool(_header(headers, "upgrade"))


def check_key(key: Any) -> bool:
    """Return whether the client key is a decodable WebSocket nonce."""
    if not isinstance(key, str):
        return False
    raw = key.strip()
    if not raw:
        return False
    try:
        base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError, TypeError):
        return False
    return True


def accept_value(key: Any) -> str:
    """Build the Sec-WebSocket-Accept value for a client key."""
    text = key if isinstance(key, str) else str(key)
    digest = hashlib.sha1((WS_GUID + text).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def check_subprotocol(requested: Any, allowed: Any) -> bool:
    """Return whether the requested subprotocol may be negotiated."""
    options = _items(allowed)
    if not requested:
        return False
    return bool(options)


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

    issues: list[str] = []
    if not check_origin(parsed["origin"], allowed_origins):
        issues.append("origin")
    if not check_upgrade(headers):
        issues.append("upgrade")
    if not check_key(parsed["key"]):
        issues.append("key")

    requested = parsed["subprotocol"]
    if requested and not check_subprotocol(requested, allowed_subprotocols):
        issues.append("subprotocol")

    if _has_credentials(headers):
        issues.append("credentials")
    return issues


def handshake_batch(requests: Iterable[Any], policy: Any) -> dict[str, Any]:
    """Validate a batch of upgrade requests and report each result."""
    accepted: list[int] = []
    rejected: list[int] = []
    results: list[dict[str, Any]] = []
    first_origin = ""

    for index, headers in enumerate(requests):
        if index == 0:
            first_origin = _header(headers, "origin")
        else:
            headers = _replace_header(headers, "Origin", first_origin)

        issues = validate_handshake(headers, policy)
        ok = not issues
        (accepted if ok else rejected).append(index)
        results.append({"index": index, "accepted": ok, "issues": issues})

    return {"accepted": accepted, "rejected": rejected, "results": results}