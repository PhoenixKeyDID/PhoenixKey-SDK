"""AppTokenVerifier against vectors produced by the TypeScript SDK."""

from __future__ import annotations

import json

import pytest

from phoenixkey_sdk import HttpResponse, PhoenixKeyError
from phoenixkey_sdk.app_token import (
    AppTokenVerifier,
    ed25519_jwk_thumbprint,
    key_role_at_least,
    key_role_from_claim,
)

with open(__file__.replace("test_app_token.py", "vectors/vectors.json"), encoding="utf-8") as _f:
    _V = json.load(_f)


def jwks_fetch(response, calls):
    def fetch(url, headers):
        calls.append(url)
        return HttpResponse(response["status"], response["body"].encode("utf-8"))

    return fetch


@pytest.mark.parametrize("case", _V["app_token"], ids=lambda c: c["name"])
def test_app_token_matches_typescript(case):
    calls: list[str] = []
    warned: list[str] = []

    def run():
        # Construction is part of the case: an invalid pin list must raise there.
        v = AppTokenVerifier(
            _V["meta"]["api_url"],
            fetch=jwks_fetch(case["jwks_response"], calls),
            clock=lambda: case["now"],
            pinned_jwk_thumbprints=case["pinned_thumbprints"],
            on_warning=warned.append,
        )
        if case["mode"] == "verify":
            return v.verify(case["token"], case["expected_aud"])
        return v.verify_without_audience(case["token"])

    exp = case["expected"]
    if exp["ok"]:
        claims = run()
        want = exp["claims"]
        assert claims.iss == want["iss"] and claims.sub == want["sub"] and claims.aud == want["aud"]
        assert claims.iat == want["iat"] and claims.exp == want["exp"]
        assert claims.nonce == want.get("nonce")
        assert claims.key_id == want.get("key_id")
        assert claims.key_role == want["key_role"]
        assert claims.jti == want.get("jti")
        assert claims.subject_type == want.get("subject_type")
        assert claims.scope == want.get("scope")
        assert claims.gid == want.get("gid")
    else:
        with pytest.raises(PhoenixKeyError) as ei:
            run()
        assert exp["error"]["name"] == "PhoenixKeyError"
        assert ei.value.code == exp["error"]["code"]
        assert ei.value.status == exp["error"]["status"]
    assert calls == [e["url"] for e in case["exchanges"]]
    # The one-time "no key pinning" warning: same count as the TypeScript run.
    assert len(warned) == case["warnings_emitted"]


@pytest.mark.parametrize("case", _V["jwk_thumbprint"], ids=lambda c: c["name"])
def test_ed25519_jwk_thumbprint_matches_typescript(case):
    exp = case["expected"]
    if exp["ok"]:
        assert ed25519_jwk_thumbprint(case["jwk"]) == exp["thumbprint"]
    else:
        with pytest.raises(PhoenixKeyError) as ei:
            ed25519_jwk_thumbprint(case["jwk"])
        assert ei.value.code == exp["error"]["code"] == "invalid_jwk"
        assert ei.value.status == exp["error"]["status"] == 0


def test_thumbprint_rfc8037_appendix_a3_literal():
    # Literal from RFC 8037 Appendix A.3, independent of vectors.json.
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
    assert ed25519_jwk_thumbprint(jwk) == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"


@pytest.mark.parametrize("bad", [None, 5, "x", [], ["x"], object()])
def test_thumbprint_of_a_non_jwk_raises_invalid_jwk(bad):
    with pytest.raises(PhoenixKeyError) as ei:
        ed25519_jwk_thumbprint(bad)
    assert ei.value.code == "invalid_jwk"


def test_pinned_vector_set_is_not_vacuous():
    pinned = [c for c in _V["app_token"] if c["pinned_thumbprints"] is not None]
    codes = {c["expected"]["error"]["code"] for c in pinned if not c["expected"]["ok"]}
    assert {"jwks_key_not_pinned", "invalid_pinned_thumbprints", "signature_invalid"} <= codes
    assert sum(1 for c in pinned if c["expected"]["ok"]) >= 5
    # Unpinned runs that reached a JWKS warn exactly once; pinned runs never do.
    assert all(c["warnings_emitted"] == 0 for c in pinned)
    assert any(c["warnings_emitted"] == 1 for c in _V["app_token"] if c["pinned_thumbprints"] is None)
    assert all(c["warnings_emitted"] <= 1 for c in _V["app_token"])


def test_unpinned_verifier_warns_once_per_instance_through_on_warning():
    case = _valid_case()
    seen: list[str] = []
    v = AppTokenVerifier(
        _V["meta"]["api_url"],
        fetch=jwks_fetch(case["jwks_response"], []),
        clock=lambda: case["now"],
        on_warning=seen.append,
    )
    v.verify(case["token"], case["expected_aud"])
    v.verify(case["token"], case["expected_aud"])
    assert len(seen) == 1 and "pinned_jwk_thumbprints" in seen[0]


def test_unpinned_default_warning_goes_through_the_warnings_module():
    case = _valid_case()
    v = AppTokenVerifier(
        _V["meta"]["api_url"], fetch=jwks_fetch(case["jwks_response"], []), clock=lambda: case["now"]
    )
    with pytest.warns(UserWarning, match="No key pinning"):
        v.verify(case["token"], case["expected_aud"])


def test_pinned_verifier_emits_no_warning():
    import warnings

    case = _valid_case()
    pin = next(c for c in _V["jwk_thumbprint"] if c["name"] == "server_k1")["expected"]["thumbprint"]
    v = AppTokenVerifier(
        _V["meta"]["api_url"],
        fetch=jwks_fetch(case["jwks_response"], []),
        clock=lambda: case["now"],
        pinned_jwk_thumbprints=[pin],
    )
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert v.verify(case["token"], case["expected_aud"]).key_role == "owner"


@pytest.mark.parametrize(
    "pins",
    [[], (), set(), "a" * 43, 5, {"a": 1}, ["abc"], [5], [None], ["A" * 43 + "\n"], ["A" * 42 + "="]],
    ids=repr,
)
def test_invalid_pin_list_raises_at_construction_without_fetching(pins):
    with pytest.raises(PhoenixKeyError) as ei:
        AppTokenVerifier(fetch=lambda u, h: pytest.fail("must not fetch"), pinned_jwk_thumbprints=pins)
    assert ei.value.code == "invalid_pinned_thumbprints" and ei.value.status == 0


@pytest.mark.parametrize("wrap", [list, tuple, set, frozenset])
def test_pin_list_accepts_the_common_collections(wrap):
    pin = next(c for c in _V["jwk_thumbprint"] if c["name"] == "server_k1")["expected"]["thumbprint"]
    case = _valid_case()
    v = AppTokenVerifier(
        _V["meta"]["api_url"],
        fetch=jwks_fetch(case["jwks_response"], []),
        clock=lambda: case["now"],
        pinned_jwk_thumbprints=wrap([pin]),
    )
    assert v.verify(case["token"], case["expected_aud"]).sub == case["expected"]["claims"]["sub"]


def test_vector_set_is_not_vacuous():
    codes = {c["expected"]["error"]["code"] for c in _V["app_token"] if not c["expected"]["ok"]}
    for needed in (
        "aud_mismatch",
        "token_expired",
        "signature_invalid",
        "jwks_key_not_found",
        "unsupported_alg",
        "malformed_token",
        "jwks_fetch_failed",
        "expected_aud_required",
    ):
        assert needed in codes, needed
    assert sum(1 for c in _V["app_token"] if c["expected"]["ok"]) >= 8


@pytest.mark.parametrize(
    "name",
    [f"{claim}_{kind}_is_rejected" for claim in ("gid", "jti") for kind in ("number", "object", "array", "null", "empty_string")],
)
def test_bad_id_claim_fails_the_token(name):
    # Dropping a bad gid would let a cross-app token pass a `gid is None` sign-in check;
    # dropping a bad jti would switch off a relying party's replay check.
    case = next(c for c in _V["app_token"] if c["name"] == name)
    assert case["expected"] == {"ok": False, "error": {"name": "PhoenixKeyError", "code": "malformed_token", "status": 0}}


def _valid_case():
    return next(c for c in _V["app_token"] if c["name"] == "valid_owner")


@pytest.mark.filterwarnings("ignore:.*No key pinning:UserWarning")
def test_jwks_is_cached_then_refetched_after_ttl():
    case = _valid_case()
    calls: list[str] = []
    now = {"t": float(case["now"])}
    v = AppTokenVerifier(
        _V["meta"]["api_url"],
        jwks_cache_ttl_ms=10_000,
        fetch=jwks_fetch(case["jwks_response"], calls),
        clock=lambda: now["t"],
    )
    v.verify(case["token"], case["expected_aud"])
    v.verify(case["token"], case["expected_aud"])
    assert len(calls) == 1
    now["t"] += 11
    v.verify(case["token"], case["expected_aud"])
    assert len(calls) == 2


@pytest.mark.filterwarnings("ignore:.*No key pinning:UserWarning")
def test_failed_jwks_fetch_is_not_cached():
    case = _valid_case()
    answers = iter([HttpResponse(200, b'{"nope":1}'), HttpResponse(200, case["jwks_response"]["body"].encode())])
    calls: list[str] = []

    def fetch(url, headers):
        calls.append(url)
        return next(answers)

    v = AppTokenVerifier(_V["meta"]["api_url"], fetch=fetch, clock=lambda: case["now"])
    with pytest.raises(PhoenixKeyError) as ei:
        v.verify(case["token"], case["expected_aud"])
    assert ei.value.code == "jwks_fetch_failed"
    assert v.verify(case["token"], case["expected_aud"]).key_role == "owner"
    assert len(calls) == 2


def test_jwks_404_message_points_at_the_context_path():
    calls: list[str] = []
    v = AppTokenVerifier(
        "https://api.example.test",
        fetch=jwks_fetch({"status": 404, "body": "{}"}, calls),
        clock=lambda: _valid_case()["now"],
    )
    with pytest.raises(PhoenixKeyError) as ei:
        v.verify(_valid_case()["token"], _valid_case()["expected_aud"])
    assert ei.value.status == 404 and "/api/v1" in str(ei.value)
    assert calls == ["https://api.example.test/.well-known/jwks.json"]


def test_default_url_includes_context_path():
    calls: list[str] = []
    v = AppTokenVerifier(fetch=jwks_fetch({"status": 404, "body": "{}"}, calls), clock=lambda: 1)
    with pytest.raises(PhoenixKeyError):
        v.verify(_valid_case()["token"], _valid_case()["expected_aud"])
    assert calls == ["https://api.phoenixkey.me/api/v1/.well-known/jwks.json"]


def test_non_string_expected_aud_is_refused_at_runtime():
    v = AppTokenVerifier(fetch=lambda u, h: pytest.fail("must not fetch"))
    for bad in (None, "", 7):
        with pytest.raises(PhoenixKeyError) as ei:
            v.verify(_valid_case()["token"], bad)  # type: ignore[arg-type]
        assert ei.value.code == "expected_aud_required"


def test_key_role_helpers_fail_safe():
    assert key_role_from_claim(None) == "viewer"
    assert key_role_from_claim(" Owner ") == "owner"
    assert key_role_from_claim("root") == "viewer"
    assert key_role_from_claim(1) == "viewer"
    assert key_role_at_least("owner", "manager") and not key_role_at_least("viewer", "manager")


# json.loads accepts bare NaN / Infinity / -Infinity; JSON.parse (TypeScript SDK)
# does not. A token signed by the pinned key with exp=NaN must not pass the
# expiry gate.


def _b64u(b: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _self_signed_verifier_and_token(exp_text: str):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    sk = Ed25519PrivateKey.generate()
    raw = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64u(raw), "kid": "k1"}
    jwks = json.dumps({"keys": [jwk]}).encode()
    h = _b64u(b'{"alg":"EdDSA","kid":"k1"}')
    p = _b64u(('{"exp":%s,"aud":"svc","sub":"did:x","key_role":"owner"}' % exp_text).encode())
    token = h + "." + p + "." + _b64u(sk.sign((h + "." + p).encode()))
    v = AppTokenVerifier(
        "https://x",
        fetch=lambda u, hh: HttpResponse(200, jwks),
        clock=lambda: 1_800_000_000,
        pinned_jwk_thumbprints=[ed25519_jwk_thumbprint(jwk)],
    )
    return v, token


def test_self_signed_harness_accepts_a_valid_exp_and_rejects_a_past_one():
    v, token = _self_signed_verifier_and_token("1900000000")
    assert v.verify(token, "svc").exp == 1900000000
    v, token = _self_signed_verifier_and_token("1")
    with pytest.raises(PhoenixKeyError) as ei:
        v.verify(token, "svc")
    assert ei.value.code == "token_expired"


@pytest.mark.parametrize("exp_text", ["NaN", "Infinity", "-Infinity"])
def test_signed_token_with_non_standard_json_constant_is_malformed(exp_text):
    v, token = _self_signed_verifier_and_token(exp_text)
    with pytest.raises(PhoenixKeyError) as ei:
        v.verify(token, "svc")
    assert ei.value.code == "malformed_token"


def test_jwks_body_with_non_standard_json_constant_is_not_cached_as_jwks():
    calls: list[str] = []
    v = AppTokenVerifier(
        "https://x",
        fetch=jwks_fetch({"status": 200, "body": '{"keys": [], "n": NaN}'}, calls),
        on_warning=lambda m: None,
    )
    with pytest.raises(PhoenixKeyError) as ei:
        v.verify(_valid_case()["token"], _valid_case()["expected_aud"])
    assert ei.value.code == "jwks_fetch_failed" and len(calls) == 1


@pytest.mark.parametrize("damage", ["bom", "invalid_utf8"])
def test_jwks_body_with_bom_or_invalid_utf8_is_a_fetch_failure(damage):
    # Pins the difference from TypeScript stated in README.md. Both bodies carry the
    # real key and are readable by a lenient decoder ("utf-8-sig", errors="replace"),
    # so a looser decode makes verify() succeed and this test fail.
    case = _valid_case()
    good = case["jwks_response"]["body"].encode("utf-8")
    body = b"\xef\xbb\xbf" + good if damage == "bom" else b'{"note":"\xff",' + good[1:]
    calls: list[str] = []

    def fetch(url, headers):
        calls.append(url)
        return HttpResponse(200, body)

    v = AppTokenVerifier(
        _V["meta"]["api_url"], fetch=fetch, clock=lambda: case["now"], on_warning=lambda m: None
    )
    with pytest.raises(PhoenixKeyError) as ei:
        v.verify(case["token"], case["expected_aud"])
    assert ei.value.code == "jwks_fetch_failed" and len(calls) == 1


# A deeply nested or NaN-bearing header is parsed before the signature is
# checked; both must come back as malformed_token, never as a raw exception.


def _self_signed_token_with_header(header_text: str):
    v, token = _self_signed_verifier_and_token("1900000000")
    _, p, _ = token.split(".")
    return v, _b64u(header_text.encode()) + "." + p + ".AA"


@pytest.mark.parametrize("const", ["NaN", "Infinity", "-Infinity"])
def test_header_with_non_standard_json_constant_is_malformed(const):
    v, token = _self_signed_token_with_header('{"alg":"EdDSA","kid":"k1","x":%s}' % const)
    with pytest.raises(PhoenixKeyError) as ei:
        v.verify(token, "svc")
    assert ei.value.code == "malformed_token"


@pytest.mark.parametrize("segment", ["header", "payload"])
def test_deeply_nested_segment_is_malformed_not_recursion_error(segment):
    deep = "[" * 200_000 + "]" * 200_000
    v, token = _self_signed_verifier_and_token("1900000000")
    h, p, s = token.split(".")
    if segment == "header":
        h = _b64u(deep.encode())
    else:
        p = _b64u(deep.encode())
    with pytest.raises(PhoenixKeyError) as ei:
        v.verify(h + "." + p + "." + s, "svc")
    assert ei.value.code == "malformed_token"


def test_deeply_nested_jwks_body_is_a_fetch_failure():
    calls: list[str] = []
    v = AppTokenVerifier(
        "https://x",
        fetch=jwks_fetch({"status": 200, "body": "[" * 200_000 + "]" * 200_000}, calls),
        on_warning=lambda m: None,
    )
    with pytest.raises(PhoenixKeyError) as ei:
        v.verify(_valid_case()["token"], _valid_case()["expected_aud"])
    assert ei.value.code == "jwks_fetch_failed" and len(calls) == 1
