from wshand.check import (
    accept_value,
    check_origin,
    check_upgrade,
    handshake_batch,
    parse_handshake,
)

KEY = "dGhlIHNhbXBsZSBub25jZQ=="
ORIGIN = "https://chat.example"
POLICY = {
    "allowed_origins": {ORIGIN},
    "allowed_subprotocols": {"chat"},
}


def _headers(**overrides):
    headers = {
        "Host": "chat.example",
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Key": KEY,
        "Origin": ORIGIN,
        "Sec-WebSocket-Protocol": "chat",
    }
    headers.update(overrides)
    return headers


def test_parse_handshake_reads_all_fields():
    parsed = parse_handshake(_headers())

    assert parsed["upgrade"] == "websocket"
    assert parsed["connection"].lower() == "upgrade"
    assert parsed["key"] == KEY
    assert parsed["origin"] == ORIGIN
    assert parsed["subprotocol"] == "chat"


def test_origin_requires_exact_allowlisted_origin():
    allowed = {ORIGIN}

    assert check_origin(ORIGIN, allowed) is True
    assert check_origin("https://chat.example.evil.test", allowed) is False
    assert check_origin("http://chat.example", allowed) is False
    assert check_origin("", allowed) is False


def test_upgrade_requires_websocket_and_connection_tokens():
    assert check_upgrade(_headers()) is True
    assert check_upgrade(_headers(Upgrade="h2c")) is False
    assert check_upgrade(_headers(Connection="keep-alive")) is False


def test_accept_value_matches_rfc6455_sample():
    assert accept_value(KEY) == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


def test_batch_keeps_each_request_origin_independent():
    requests = [
        _headers(),
        _headers(Origin="https://evil.example"),
    ]

    result = handshake_batch(requests, POLICY)

    assert result["accepted"] == [0]
    assert result["rejected"] == [1]
    assert result["results"][1]["issues"] == ["origin"]