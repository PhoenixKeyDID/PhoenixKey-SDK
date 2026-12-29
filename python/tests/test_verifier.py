"""PhoenixKeyVerifier against the vectors produced by the TypeScript SDK."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from phoenixkey_sdk import HttpResponse, PhoenixKeyError, PhoenixKeyVerifier
from phoenixkey_sdk.verifier import DEFAULT_PHOENIXKEY_API_URL

with open(__file__.replace("test_verifier.py", "vectors/vectors.json"), encoding="utf-8") as _f:
    _V = json.load(_f)


def replay_fetch(exchanges):
    """A fetch that answers exactly what the TypeScript run saw, and logs requests."""
    by_url = {e["url"]: e for e in exchanges}
    calls: list[str] = []

    def fetch(url, headers):
        calls.append(url)
        assert headers.get("Accept") == "application/json"
        if url not in by_url:
            raise AssertionError(f"unexpected request: {url}")
        e = by_url[url]
        return HttpResponse(e["status"], e["body"].encode("utf-8"))

    return fetch, calls


def check_result(res, expected, reason_match=None):
    assert res.valid is expected["valid"]
    assert res.envelope == expected.get("envelope")
    if reason_match == "prefix":
        assert res.reason is not None and res.reason.startswith(expected["reason"].split(":")[0] + ":")
    else:
        assert res.reason == expected.get("reason")


@pytest.mark.parametrize("case", _V["intent"], ids=lambda c: c["name"])
def test_verify_intent_matches_typescript(case):
    fetch, calls = replay_fetch(case["exchanges"])
    v = PhoenixKeyVerifier(case["api_url"], network="preprod", fetch=fetch, clock=lambda: case["now"])
    res = v.verify_intent(
        user_did=case["user_did"],
        intent=json.loads(case["intent_json"]),
        signature=case["signature"],
        public_key_hex=case.get("public_key_hex"),
    )
    check_result(res, case["expected"], case.get("reason_match"))
    assert res.user_did == case["user_did"]
    # Same requests, same order, same URLs (including the ?key= hint).
    assert calls == [e["url"] for e in case["exchanges"]]


@pytest.mark.parametrize("case", _V["auth_proof"], ids=lambda c: c["name"])
def test_verify_auth_proof_matches_typescript(case):
    fetch, calls = replay_fetch(case["exchanges"])
    kwargs = {}
    if "accept_legacy_envelope" in case:
        kwargs["accept_legacy_envelope"] = case["accept_legacy_envelope"]
    v = PhoenixKeyVerifier(_V["meta"]["api_url"], network="preprod", fetch=fetch, clock=lambda: case["now"], **kwargs)
    res = v.verify_auth_proof(**case["request"])
    check_result(res, case["expected"])
    assert calls == [e["url"] for e in case["exchanges"]]


def test_vector_set_covers_the_negative_cases():
    reasons = {c["expected"].get("reason", "").split(":")[0] for c in _V["intent"]}
    for needed in (
        "key_revoked",
        "key_role_not_owner",
        "key_mismatch",
        "resolve_failed",
        "signature_invalid",
        "timestamp_skew",
        "verify_failed",
    ):
        assert needed in reasons, needed
    assert any(c["expected"]["valid"] for c in _V["intent"])
    assert len(_V["intent"]) >= 50 and len(_V["auth_proof"]) >= 15


# ── behaviour that is not a TypeScript vector ────────────────────────────────


def _record_body(pub, status="active"):
    return json.dumps(
        {"code": 1000, "result": {"public_key_hex": pub, "key_role": "owner", "status": status}}
    ).encode()


def test_default_api_url_has_context_path():
    assert DEFAULT_PHOENIXKEY_API_URL == "https://api.phoenixkey.me/api/v1"
    urls = []

    def fetch(url, headers):
        urls.append(url)
        return HttpResponse(404, b"{}")

    PhoenixKeyVerifier(fetch=fetch).verify_auth_proof(
        user_did="did:x", signature="00", challenge="c", domain="d", timestamp=1
    )
    # timestamp 1 is skewed -> no request at all
    assert urls == []
    v = PhoenixKeyVerifier(fetch=fetch, clock=lambda: 1)
    v.verify_auth_proof(user_did="did:x", signature="00", challenge="c", domain="d", timestamp=1)
    assert urls == ["https://api.phoenixkey.me/api/v1/identity/did%3Ax/pubkey"]


def test_no_cache_by_default_means_every_verify_hits_the_server():
    n = {"calls": 0}

    def fetch(url, headers):
        n["calls"] += 1
        return HttpResponse(200, _record_body("02" + "11" * 32))

    v = PhoenixKeyVerifier("https://x/api/v1", network="preprod", fetch=fetch)
    v.resolve_key("did:a")
    v.resolve_key("did:a")
    assert n["calls"] == 2


def test_cache_is_keyed_by_did_and_key_and_expires():
    now = {"t": 1000.0}
    urls: list[str] = []

    def fetch(url, headers):
        urls.append(url)
        return HttpResponse(200, _record_body("02" + "11" * 32))

    v = PhoenixKeyVerifier("https://x/api/v1", network="preprod", cache_ttl_ms=30_000, fetch=fetch, clock=lambda: now["t"])
    v.resolve_key("did:a")
    v.resolve_key("did:a")  # cached
    v.resolve_key("did:a", "0xAB")  # different key -> its own entry
    v.resolve_key("did:a", "ab")  # same normalised key -> cached
    v.resolve_key("did:b")  # different DID
    assert len(urls) == 3
    now["t"] += 29.9
    v.resolve_key("did:a")
    assert len(urls) == 3
    now["t"] += 0.2  # past 30 s
    v.resolve_key("did:a")
    assert len(urls) == 4


def test_missing_timestamp_fails_closed():
    v = PhoenixKeyVerifier("https://x/api/v1", network="preprod", fetch=lambda u, h: pytest.fail("must not fetch"))
    res = v.verify_intent(user_did="did:a", intent={"type": "T"}, signature="00")
    assert not res.valid and res.reason == "timestamp_skew"
    res = v.verify_intent(user_did="did:a", intent={"timestamp": True}, signature="00")
    assert not res.valid and res.reason == "timestamp_skew"


def test_transport_failure_becomes_resolve_failed_not_an_exception():
    def fetch(url, headers):
        raise PhoenixKeyError(status=0, code="network_error", message="Request failed: boom")

    v = PhoenixKeyVerifier("https://x/api/v1", network="preprod", fetch=fetch, clock=lambda: 5)
    res = v.verify_intent(user_did="did:a", intent={"timestamp": 5}, signature="00")
    assert not res.valid and res.reason == "resolve_failed: Request failed: boom"


def test_resolve_key_raises_phoenixkey_error_on_404_with_key_hint():
    def fetch(url, headers):
        return HttpResponse(404, b"{}")

    v = PhoenixKeyVerifier("https://x/api/v1", network="preprod", fetch=fetch)
    with pytest.raises(PhoenixKeyError) as ei:
        v.resolve_key("did:a", "ab")
    assert ei.value.status == 404 and ei.value.code == "resolve_failed"
    assert ei.value.user_message_key == "errors.not_found"


# Real server envelopes (measured on api.phoenixkey.me; backend PR #755):
# a DID missing its 64-hex segment gets 400 code 2094, an unknown DID/key gets
# 404 code 3002. The SDK must keep both apart (issue #47).
_MSG_2094 = "DID is missing its 64-hex segment; send the full did:phoenix:<13 chars>:<64 hex>"
_MSG_3002 = "Authorized key not found"


def _serve_error(status, body):
    return lambda url, headers: HttpResponse(status, body)


@pytest.mark.parametrize("message", ["", "  "])
def test_lookup_error_with_blank_message_uses_the_fallback(message):
    body = json.dumps({"code": 3002, "message": message}).encode()
    v = PhoenixKeyVerifier("https://x/api/v1", network="preprod", fetch=_serve_error(404, body))
    with pytest.raises(PhoenixKeyError) as ei:
        v.resolve_key("did:phoenix:aaaaaaaaaaaaa:" + "0" * 64)
    assert ei.value.raw_code == 3002
    assert ei.value.message == "PhoenixKey pubkey lookup failed: 404"


def test_lookup_error_keeps_server_code_2094_and_message():
    body = json.dumps({"code": 2094, "message": _MSG_2094}).encode()
    v = PhoenixKeyVerifier("https://x/api/v1", network="preprod", fetch=_serve_error(400, body))
    with pytest.raises(PhoenixKeyError) as ei:
        v.resolve_key("did:phoenix:aaaaaaaaaaaaa")
    assert ei.value.status == 400
    assert ei.value.code == "resolve_failed"  # string code keeps its old meaning
    assert ei.value.raw_code == 2094
    assert ei.value.message == _MSG_2094  # the server's sentence, verbatim


def test_lookup_error_keeps_server_code_3002_and_message():
    body = json.dumps({"code": 3002, "message": _MSG_3002}).encode()
    v = PhoenixKeyVerifier("https://x/api/v1", network="preprod", fetch=_serve_error(404, body))
    with pytest.raises(PhoenixKeyError) as ei:
        v.resolve_pubkey("did:phoenix:aaaaaaaaaaaaa:" + "0" * 64)
    assert ei.value.status == 404
    assert ei.value.code == "resolve_failed"
    assert ei.value.raw_code == 3002
    assert ei.value.message == _MSG_3002


def test_verify_intent_reason_carries_the_server_message():
    body = json.dumps({"code": 2094, "message": _MSG_2094}).encode()
    v = PhoenixKeyVerifier("https://x/api/v1", network="preprod", fetch=_serve_error(400, body), clock=lambda: 100)
    res = v.verify_intent(
        user_did="did:phoenix:aaaaaaaaaaaaa",
        intent={"type": "T", "timestamp": 100},
        signature="00",
    )
    assert res.valid is False
    assert res.reason == f"resolve_failed: {_MSG_2094}"


def test_lookup_error_non_json_body_keeps_old_behaviour():
    # Same as before: no extra error, no invented code.
    v = PhoenixKeyVerifier("https://x/api/v1", network="preprod", fetch=_serve_error(400, b"<html>Bad Request</html>"))
    with pytest.raises(PhoenixKeyError) as ei:
        v.resolve_key("did:a")
    assert ei.value.status == 400
    assert ei.value.code == "resolve_failed"
    assert ei.value.raw_code is None
    assert ei.value.message == "PhoenixKey pubkey lookup failed: 400"


def test_lookup_error_json_without_numeric_code_invents_nothing():
    body = json.dumps({"code": "oops", "message": "boom"}).encode()
    v = PhoenixKeyVerifier("https://x/api/v1", network="preprod", fetch=_serve_error(500, body))
    with pytest.raises(PhoenixKeyError) as ei:
        v.resolve_key("did:a")
    assert ei.value.status == 500
    assert ei.value.code == "resolve_failed"
    assert ei.value.raw_code is None
    assert ei.value.message == "PhoenixKey pubkey lookup failed: 500"


def test_resolve_pubkey_gates():
    pub = "02" + "22" * 32

    def serve(status, role="owner"):
        body = json.dumps({"result": {"public_key_hex": pub, "key_role": role, "status": status}}).encode()
        return lambda url, headers: HttpResponse(200, body)

    assert PhoenixKeyVerifier("https://x", network="preprod", fetch=serve("active")).resolve_pubkey("did:a") == pub
    with pytest.raises(PhoenixKeyError) as ei:
        PhoenixKeyVerifier("https://x", network="preprod", fetch=serve("revoked")).resolve_pubkey("did:a")
    assert ei.value.code == "key_revoked"
    with pytest.raises(PhoenixKeyError) as ei:
        PhoenixKeyVerifier("https://x", network="preprod", fetch=serve("active", "viewer")).resolve_pubkey("did:a", "ab")
    assert ei.value.code == "key_role_not_owner"
    # role is only enforced when a specific key was asked for (same as the TS SDK)
    assert PhoenixKeyVerifier("https://x", network="preprod", fetch=serve("active", "viewer")).resolve_pubkey("did:a") == pub


_NONFINITE = [float("nan"), float("inf"), float("-inf")]


@pytest.mark.parametrize("bad", [*_NONFINITE, "100", "NaN", None, True, [100], 100.5, -5, 2**60, 10**400])
def test_auth_proof_unusable_timestamp_is_a_failed_result_not_an_exception(bad):
    v = PhoenixKeyVerifier(
        "https://x", network="preprod", fetch=lambda u, h: pytest.fail("must not fetch"), clock=lambda: 100
    )
    res = v.verify_auth_proof(user_did="d", signature="00", challenge="c", domain="x", timestamp=bad)  # type: ignore[arg-type]
    assert res.valid is False and res.reason == "timestamp_skew" and res.user_did == "d"


def test_auth_proof_whole_number_float_timestamp_still_goes_through():
    pub = "02" + "33" * 32
    urls: list[str] = []

    def fetch(url, headers):
        urls.append(url)
        return HttpResponse(200, _record_body(pub))

    v = PhoenixKeyVerifier("https://x", network="preprod", fetch=fetch, clock=lambda: 100)
    res = v.verify_auth_proof(user_did="d", signature="00", challenge="c", domain="x", timestamp=100.0)  # type: ignore[arg-type]
    assert res.reason != "timestamp_skew" and len(urls) == 1


@pytest.mark.parametrize("bad", _NONFINITE)
def test_intent_nonfinite_timestamp_is_timestamp_skew(bad):
    # abs(now - nan) > 60 is False: without an isfinite check NaN passes the gate.
    v = PhoenixKeyVerifier("https://x", network="preprod", fetch=lambda u, h: pytest.fail("must not fetch"), clock=lambda: 100)
    res = v.verify_intent(user_did="did:a", intent={"type": "T", "timestamp": bad}, signature="00")
    assert res.valid is False and res.reason == "timestamp_skew"


def test_intent_nan_timestamp_parsed_from_json_text_is_timestamp_skew():
    # json.loads accepts the bare tokens NaN / Infinity / -Infinity.
    for token in ("NaN", "Infinity", "-Infinity"):
        intent = json.loads('{"type": "T", "timestamp": ' + token + "}")
        v = PhoenixKeyVerifier("https://x", network="preprod", fetch=lambda u, h: pytest.fail("must not fetch"), clock=lambda: 100)
        res = v.verify_intent(user_did="did:a", intent=intent, signature="00")
        assert res.valid is False and res.reason == "timestamp_skew", token


def test_intent_fractional_timestamp_inside_skew_still_goes_through():
    # Unlike the auth-proof envelope, an intent timestamp is only signed as JSON.
    urls: list[str] = []

    def fetch(url, headers):
        urls.append(url)
        return HttpResponse(404, b"{}")

    v = PhoenixKeyVerifier("https://x", network="preprod", fetch=fetch, clock=lambda: 100)
    res = v.verify_intent(user_did="did:a", intent={"timestamp": 100.5}, signature="00")
    assert res.reason != "timestamp_skew" and len(urls) == 1


# ── the default urllib transport, against a real local socket ─────────────────


class _Handler(BaseHTTPRequestHandler):
    seen: list[tuple[str, str]] = []

    def do_GET(self):  # noqa: N802
        _Handler.seen.append((self.path, self.headers.get("Accept", "")))
        if "missing" in self.path:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b'{"code":1304}')
            return
        body = _record_body("02" + "44" * 32)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):  # silence
        pass


def test_default_transport_over_real_http():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}/api/v1"
        v = PhoenixKeyVerifier(base, network="preprod", timeout=5)
        key = v.resolve_key("did:phoenix:abc", "0xAB")
        assert key.public_key_hex == "02" + "44" * 32 and key.status == "active"
        assert _Handler.seen[0] == ("/api/v1/identity/did%3Aphoenix%3Aabc/pubkey?key=ab", "application/json")
        with pytest.raises(PhoenixKeyError) as ei:
            v.resolve_key("did:missing")
        assert ei.value.status == 404
    finally:
        srv.shutdown()
        srv.server_close()


def test_default_transport_refuses_non_http_schemes():
    v = PhoenixKeyVerifier("file:///etc", network="preprod", timeout=1)
    res = v.verify_auth_proof(user_did="d", signature="00", challenge="c", domain="x", timestamp=int(__import__("time").time()))
    assert not res.valid and res.reason.startswith("resolve_failed:")


def test_default_transport_reports_connection_refused_as_status_zero():
    v = PhoenixKeyVerifier("http://127.0.0.1:9", network="preprod", timeout=1)  # discard port: nothing listens
    with pytest.raises(PhoenixKeyError) as ei:
        v.resolve_key("did:a")
    assert ei.value.status == 0 and ei.value.code == "network_error"


# A Python str can carry a lone surrogate (json.loads of a JSON string holding
# "\\ud800" returns one). TextEncoder in the TypeScript SDK maps it to U+FFFD, so
# both SDKs sign/verify the same bytes and a bad login is a failed result.


def test_envelope_encodes_surrogates_like_text_encoder():
    from phoenixkey_sdk.envelope import encode_legacy_concat, encode_rp_auth_v1

    lone = json.loads('"\\ud800x\\ud83d\\ude00\\udc00"')  # lone, x, pair (joined), lone
    split_pair = "\ud83d\ude00"  # two code points in one str; TextEncoder joins them
    want = bytes.fromhex("efbfbd78f09f9880efbfbd")  # TextEncoder output for `lone`
    v1 = encode_rp_auth_v1(user_did="d", domain=lone, challenge=split_pair, timestamp=1)
    assert want in v1 and bytes.fromhex("00000004f09f9880") in v1
    assert encode_legacy_concat(domain="x", challenge=lone, timestamp=1) == want + b":x:1"


@pytest.mark.parametrize("legacy", [True, False])
@pytest.mark.parametrize("field", ["challenge", "domain"])
def test_auth_proof_lone_surrogate_is_a_failed_result_not_an_exception(field, legacy):
    pub = "02" + "33" * 32
    v = PhoenixKeyVerifier(
        "https://x", network="preprod",
        fetch=lambda u, h: HttpResponse(200, _record_body(pub)),
        clock=lambda: 100,
        accept_legacy_envelope=legacy,
    )
    args = {"challenge": "c", "domain": "x", field: json.loads('"a\\ud800b"')}
    res = v.verify_auth_proof(user_did="d", signature="00" * 64, timestamp=100, **args)
    assert res.valid is False and res.reason == "signature_invalid" and res.user_did == "d"


@pytest.mark.parametrize("sig", [None, 123, b"00" * 64, ["00"]])
def test_auth_proof_non_string_signature_is_verify_failed_not_an_exception(sig):
    pub = "02" + "33" * 32
    v = PhoenixKeyVerifier("https://x", network="preprod", fetch=lambda u, h: HttpResponse(200, _record_body(pub)), clock=lambda: 100)
    res = v.verify_auth_proof(user_did="d", signature=sig, challenge="c", domain="x", timestamp=100)  # type: ignore[arg-type]
    assert res.valid is False and res.reason is not None and res.reason.startswith("verify_failed:")


# The pubkey lookup body goes through the same strict parser as app tokens.


@pytest.mark.parametrize(
    "body",
    [
        _record_body("02" + "33" * 32)[:-1] + b', "n": NaN}',
        b"[" * 200_000 + b"]" * 200_000,
    ],
    ids=["nan", "deep"],
)
def test_pubkey_lookup_body_parsed_strictly(body):
    v = PhoenixKeyVerifier("https://x", network="preprod", fetch=lambda u, h: HttpResponse(200, body), clock=lambda: 100)
    res = v.verify_auth_proof(user_did="d", signature="00" * 64, challenge="c", domain="x", timestamp=100)
    assert res.valid is False and res.reason is not None and res.reason.startswith("resolve_failed:")


# ── input that is not what the types promise: a failed result, never a raise ──
# Every case below ran into AttributeError / RecursionError / OverflowError /
# TypeError before; the TypeScript SDK reports each as `valid: false`.

_PUB = "02" + "33" * 32
_NOT_STR = [None, 5, True, 1.5, b"abc", ["a"], {"a": 1}]
_NOT_STR_IDS = ["none", "int", "bool", "float", "bytes", "list", "dict"]


def _verifier_with_key(calls=None):
    def fetch(url, headers):
        if calls is not None:
            calls.append(url)
        return HttpResponse(200, _record_body(_PUB))

    return PhoenixKeyVerifier("https://x", network="preprod", fetch=fetch, clock=lambda: 100)


@pytest.mark.parametrize("legacy", [True, False])
@pytest.mark.parametrize("bad", _NOT_STR, ids=_NOT_STR_IDS)
@pytest.mark.parametrize("field", ["challenge", "domain", "user_did"])
def test_auth_proof_non_string_field_is_verify_failed_not_an_exception(field, bad, legacy):
    calls: list[str] = []
    v = PhoenixKeyVerifier(
        "https://x", network="preprod",
        fetch=lambda u, h: calls.append(u) or HttpResponse(200, _record_body(_PUB)),
        clock=lambda: 100,
        accept_legacy_envelope=legacy,
    )
    args = {"user_did": "did:a", "challenge": "c", "domain": "x", field: bad}
    res = v.verify_auth_proof(signature="00" * 64, timestamp=100, **args)
    assert res.valid is False
    assert res.reason is not None and res.reason.startswith(f"verify_failed: {field} must be a string")
    assert calls == []  # refused before any lookup


def _nest(kind: str, depth: int):
    """Build nesting iteratively -- a literal or recursive builder would itself overflow."""
    node: object = 1
    for _ in range(depth):
        node = [node] if kind == "list" else {"a": node}
    return node


@pytest.mark.parametrize("depth", [600, 200_000])
@pytest.mark.parametrize("kind", ["list", "dict"])
def test_intent_deeply_nested_is_a_failed_result_not_recursionerror(kind, depth):
    intent = {"type": "T", "timestamp": 100, "body": _nest(kind, depth)}
    res = _verifier_with_key().verify_intent(user_did="did:a", intent=intent, signature="00" * 64)
    assert res.valid is False
    assert res.reason == "verify_failed: intent nested too deeply"
    assert res.user_did == "did:a"


def test_intent_nesting_just_inside_the_limit_still_verifies_to_signature_invalid():
    intent = {"type": "T", "timestamp": 100, "body": _nest("list", 50)}
    res = _verifier_with_key().verify_intent(user_did="did:a", intent=intent, signature="00" * 64)
    assert res.valid is False and res.reason == "signature_invalid"


_UNSAFE_NUMBERS = [
    10**400,
    -(10**400),
    10**309,
    2**53 + 1,
    -(2**53) - 1,
    float("nan"),
    float("inf"),
    float("-inf"),
    json.loads("1e999"),  # json.loads turns this into inf
    json.loads("1" + "0" * 400),  # a 401-digit integer literal
]


@pytest.mark.parametrize("n", _UNSAFE_NUMBERS, ids=lambda n: repr(n)[:14])
def test_intent_unsafe_number_is_verify_failed_not_overflowerror(n):
    for intent in (
        {"type": "T", "timestamp": 100, "body": {"amount": n}},
        {"type": "T", "timestamp": 100, "body": [[n]]},
    ):
        res = _verifier_with_key().verify_intent(user_did="did:a", intent=intent, signature="00" * 64)
        assert res.valid is False
        assert res.reason is not None and res.reason.startswith("verify_failed:")


@pytest.mark.parametrize("n", [2**53, -(2**53), 1e300, 0.5])
def test_intent_numbers_inside_the_safe_range_reach_the_signature_check(n):
    intent = {"type": "T", "timestamp": 100, "body": {"amount": n}}
    res = _verifier_with_key().verify_intent(user_did="did:a", intent=intent, signature="00" * 64)
    assert res.valid is False and res.reason == "signature_invalid"


@pytest.mark.parametrize(
    "body",
    [{"a": object()}, {"a": b"bytes"}, {"a": {1, 2}}, {1: "non-string key"}, {"a": {None: 1}}],
    ids=["object", "bytes", "set", "int-key", "nested-none-key"],
)
def test_intent_value_json_cannot_carry_is_verify_failed_not_typeerror(body):
    intent = {"type": "T", "timestamp": 100, "body": body}
    res = _verifier_with_key().verify_intent(user_did="did:a", intent=intent, signature="00" * 64)
    assert res.valid is False
    assert res.reason is not None and res.reason.startswith("verify_failed:")


@pytest.mark.parametrize("bad", [5, True, 1.5, b"ab", ["ab"], {"a": 1}], ids=lambda b: type(b).__name__)
def test_intent_non_string_public_key_hex_is_resolve_failed_before_any_lookup(bad):
    # The reason text is the one raised by normalize_hex itself (it throws before
    # the lookup), and `calls == []` below shows that no request went out.
    calls: list[str] = []
    v = _verifier_with_key(calls)
    res = v.verify_intent(
        user_did="did:a",
        intent={"type": "T", "timestamp": 100},
        signature="00" * 64,
        public_key_hex=bad,  # type: ignore[arg-type]
    )
    assert res.valid is False
    assert res.reason == f"resolve_failed: hex value must be a string, got {type(bad).__name__}"
    assert calls == []


@pytest.mark.parametrize("bad", [5, True, b"ab", ["ab"], {"a": 1}], ids=lambda b: type(b).__name__)
def test_normalize_hex_and_resolve_key_raise_typeerror_on_non_string(bad):
    from phoenixkey_sdk.verifier import normalize_hex

    with pytest.raises(TypeError):
        normalize_hex(bad)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        _verifier_with_key().resolve_key("did:a", bad)  # type: ignore[arg-type]


# ── integers a double holds exactly are valid intent content ──────────────────


def _signed_intent_verifier(intent):
    """A verifier that knows a freshly generated P-256 key, and a signature over ``intent``."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from phoenixkey_sdk import canonical_json_bytes

    key = ec.generate_private_key(ec.SECP256R1())
    pub = key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()
    sig = key.sign(canonical_json_bytes(intent), ec.ECDSA(hashes.SHA256())).hex()
    v = PhoenixKeyVerifier("https://x", network="preprod", fetch=lambda u, h: HttpResponse(200, _record_body(pub)), clock=lambda: 100)
    return v, sig


@pytest.mark.parametrize("amount", [10**18, 1152921504606847000, 9007199254740994, -(10**18)])
def test_intent_with_integer_a_double_holds_exactly_verifies_end_to_end(amount):
    intent = {"type": "T", "timestamp": 100, "body": {"amount": amount}}
    v, sig = _signed_intent_verifier(intent)
    res = v.verify_intent(user_did="did:a", intent=intent, signature=sig)
    assert res.valid is True and res.reason is None


@pytest.mark.parametrize("amount", [1152921504606846976, 9007199254740993, 10**21])
def test_intent_with_integer_a_double_would_change_is_verify_failed(amount):
    intent = {"type": "T", "timestamp": 100, "body": {"amount": amount}}
    v, sig = _signed_intent_verifier({"type": "T", "timestamp": 100, "body": {"amount": 0}})
    res = v.verify_intent(user_did="did:a", intent=intent, signature=sig)
    assert res.valid is False
    assert res.reason is not None and res.reason.startswith("verify_failed:")


def test_intent_with_split_surrogate_pair_verifies_like_the_joined_character():
    # Two lone halves put together by the caller are two characters in a Python
    # str; the signer (TypeScript) signed the one astral character, UTF-8 bytes
    # f0 9f 98 80.
    intent = {"type": "T", "timestamp": 100, "display_text": chr(0xD83D) + chr(0xDE00)}
    assert len(intent["display_text"]) == 2
    v, sig = _signed_intent_verifier({"type": "T", "timestamp": 100, "display_text": "\U0001f600"})
    assert v.verify_intent(user_did="did:a", intent=intent, signature=sig).valid is True


# ── user_did that is not text, or cannot go into a URL ────────────────────────


@pytest.mark.parametrize("bad", _NOT_STR, ids=_NOT_STR_IDS)
def test_intent_non_string_user_did_is_verify_failed_before_any_lookup(bad):
    calls: list[str] = []
    res = _verifier_with_key(calls).verify_intent(
        user_did=bad,  # type: ignore[arg-type]
        intent={"type": "T", "timestamp": 100},
        signature="00" * 64,
    )
    assert res.valid is False
    assert res.reason == f"verify_failed: user_did must be a string, got {type(bad).__name__}"
    assert calls == []


@pytest.mark.parametrize("bad", _NOT_STR, ids=_NOT_STR_IDS)
def test_intent_and_auth_proof_use_the_same_reason_for_a_non_string_user_did(bad):
    v = _verifier_with_key()
    a = v.verify_intent(user_did=bad, intent={"timestamp": 100}, signature="00")  # type: ignore[arg-type]
    b = v.verify_auth_proof(user_did=bad, signature="00", challenge="c", domain="x", timestamp=100)  # type: ignore[arg-type]
    assert a.reason == b.reason


_LONE = ["did:" + chr(0xD83D), "did:" + chr(0xDE00), "did:" + chr(0xDE00) + chr(0xD83D)]


@pytest.mark.parametrize("did", _LONE, ids=["high", "low", "reversed"])
def test_resolve_with_lone_surrogate_in_user_did_is_value_error_without_a_request(did):
    calls: list[str] = []
    v = _verifier_with_key(calls)
    with pytest.raises(ValueError, match="lone surrogate"):
        v.resolve_key(did)
    with pytest.raises(ValueError, match="lone surrogate"):
        v.resolve_pubkey(did)
    assert calls == []


@pytest.mark.parametrize("did", _LONE, ids=["high", "low", "reversed"])
def test_verify_with_lone_surrogate_in_user_did_is_resolve_failed(did):
    calls: list[str] = []
    v = _verifier_with_key(calls)
    res = v.verify_intent(user_did=did, intent={"timestamp": 100}, signature="00" * 64)
    assert res.valid is False and res.reason is not None and res.reason.startswith("resolve_failed:")
    res = v.verify_auth_proof(user_did=did, signature="00" * 64, challenge="c", domain="x", timestamp=100)
    assert res.valid is False and res.reason is not None and res.reason.startswith("resolve_failed:")
    assert calls == []


@pytest.mark.parametrize("bad", [5, None, True, b"did:a", ["did:a"]], ids=lambda b: type(b).__name__)
def test_resolve_with_non_string_user_did_is_type_error(bad):
    v = _verifier_with_key()
    with pytest.raises(TypeError):
        v.resolve_key(bad)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        v.resolve_pubkey(bad)  # type: ignore[arg-type]


def test_resolve_joins_a_split_surrogate_pair_in_user_did_like_encode_uri_component():
    calls: list[str] = []
    _verifier_with_key(calls).resolve_key("did:" + chr(0xD83D) + chr(0xDE00))
    assert calls == ["https://x/identity/did%3A%F0%9F%98%80/pubkey"]


def test_resolve_joins_a_split_surrogate_pair_in_public_key_hex_like_encode_uri_component():
    calls: list[str] = []
    v = PhoenixKeyVerifier(
        "https://x", network="preprod",
        fetch=lambda u, h: calls.append(u) or HttpResponse(200, _record_body(_PUB)),
        clock=lambda: 100,
        cache_ttl_ms=30_000,
    )
    v.resolve_key("did:a", "ab" + chr(0xD83D) + chr(0xDE00))
    v.resolve_key("did:a", "ab\U0001f600")  # same key once joined -> cached, no second request
    assert calls == ["https://x/identity/did%3Aa/pubkey?key=ab%F0%9F%98%80"]


def test_public_key_hex_is_lowercased_after_joining_the_pair_like_typescript():
    # U+10400 DESERET CAPITAL LONG I lowercases to U+10428. Held as two halves,
    # str.lower() alone would leave it unchanged; TypeScript lowercases the code point.
    from phoenixkey_sdk.verifier import normalize_hex

    assert normalize_hex(chr(0xD801) + chr(0xDC00)) == "\U00010428"
    calls: list[str] = []
    _verifier_with_key(calls).resolve_key("did:a", chr(0xD801) + chr(0xDC00))
    assert calls == ["https://x/identity/did%3Aa/pubkey?key=%F0%90%90%A8"]


def test_resolve_with_lone_surrogate_in_public_key_hex_is_value_error_without_a_request():
    calls: list[str] = []
    v = _verifier_with_key(calls)
    with pytest.raises(ValueError, match="public_key_hex contains a lone surrogate"):
        v.resolve_key("did:a", "ab" + chr(0xD800))
    with pytest.raises(ValueError, match="lone surrogate"):
        v.resolve_pubkey("did:a", chr(0xDE00))
    res = v.verify_intent(user_did="did:a", intent={"timestamp": 100}, signature="00", public_key_hex=chr(0xD800))
    assert res.valid is False and res.reason is not None and res.reason.startswith("resolve_failed:")
    assert calls == []


def _legacy_case():
    return next(c for c in _V["auth_proof"] if c["name"] == "legacy_valid_when_accepted")


def test_default_rejects_legacy_envelope():
    case = _legacy_case()
    fetch, _ = replay_fetch(case["exchanges"])
    v = PhoenixKeyVerifier(_V["meta"]["api_url"], network="preprod", fetch=fetch, clock=lambda: case["now"])
    res = v.verify_auth_proof(**case["request"])
    assert res.valid is False and res.envelope is None


def test_explicit_true_accepts_legacy_envelope():
    case = _legacy_case()
    fetch, _ = replay_fetch(case["exchanges"])
    v = PhoenixKeyVerifier(
        _V["meta"]["api_url"], network="preprod", fetch=fetch, clock=lambda: case["now"], accept_legacy_envelope=True
    )
    res = v.verify_auth_proof(**case["request"])
    assert res.valid is True and res.envelope == "legacy"
