"""Network name in off-chain signed messages.

The vector file is the copy kept in ``test/vectors`` of this repository, itself taken from
PhoenixKey-Core, ``rust_core/tests/vectors/offchain-signing-network.json``.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from phoenixkey_sdk import (
    HttpResponse,
    PhoenixKeyError,
    PhoenixKeyVerifier,
    canonical_json_bytes,
    encode_legacy_concat,
    encode_rp_auth_v1,
    wrap_offchain_message,
)
from phoenixkey_sdk.verifier import DEFAULT_PHOENIXKEY_API_URL

_SHARED = json.loads(
    (Path(__file__).parents[2] / "test" / "vectors" / "offchain-signing-network.json").read_text("utf-8")
)
_CASES = [(_SHARED["test_key"]["public_key_hex"], c) for c in _SHARED["cases"]] + [
    (_SHARED["server_cases"]["public_key_hex"], c) for c in _SHARED["server_cases"]["cases"]
]
NETWORKS = ("preprod", "preview", "mainnet")
DID = "did:phoenix:aaaaaaaaaaaaa:" + "0" * 64
NOW = 1_798_000_000
PROOF = {"user_did": DID, "challenge": "c1", "domain": "example.test", "timestamp": NOW}
INTENT = {
    "type": "transfer",
    "body": {"b": 1, "a": "x"},
    "domain": "example.test",
    "nonce": "n1",
    "timestamp": NOW,
    "display_text": "Pay",
}
_KEY = ec.generate_private_key(ec.SECP256R1())


def bound(network: str, message: bytes) -> bytes:
    """Expected bytes, written out here instead of taken from the function under test."""
    return message if network == "preprod" else b"PHOENIXKEY_NET:" + network.encode() + b":" + message


def sign(message: bytes) -> str:
    return _KEY.sign(message, ec.ECDSA(hashes.SHA256())).hex()


def verifier(network: str = "preprod") -> PhoenixKeyVerifier:
    pub = _KEY.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    body = json.dumps(
        {"code": 1000, "result": {"public_key_hex": pub.hex(), "key_role": "owner", "status": "active"}}
    ).encode()
    return PhoenixKeyVerifier(
        "https://x/api/v1",
        accept_legacy_envelope=network == "preprod",
        network=network,
        fetch=lambda url, headers: HttpResponse(200, body),
        clock=lambda: NOW,
    )


def test_vectors_cover_three_networks_from_both_sides():
    assert len(_CASES) == 18
    assert {c["network"] for _, c in _CASES} == set(NETWORKS)


@pytest.mark.parametrize(("key", "case"), _CASES)
def test_shared_vector(key, case):
    message = bytes.fromhex(case["message_hex"])
    wrapped = wrap_offchain_message(case["network"], message)
    assert wrapped.hex() == case["wrapped_hex"]
    assert hashlib.sha256(wrapped).hexdigest() == case["sha256"]
    public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key))
    signature = bytes.fromhex(case["ed25519_signature_hex"])
    public_key.verify(signature, wrapped)
    for other in NETWORKS:
        if other != case["network"]:
            with pytest.raises(InvalidSignature):
                public_key.verify(signature, wrap_offchain_message(other, message))


@pytest.mark.parametrize("name", [*_SHARED["rejected_networks"], None])
def test_unknown_network_is_refused(name):
    with pytest.raises(PhoenixKeyError) as e:
        wrap_offchain_message(name, b"m")
    assert e.value.code == "offchain_network_unknown"
    with pytest.raises(PhoenixKeyError):
        PhoenixKeyVerifier(network=name)


@pytest.mark.parametrize("case", _SHARED["rejected_messages"], ids=lambda c: c["id"])
@pytest.mark.parametrize("network", NETWORKS)
def test_wrapped_message_is_refused(network, case):
    with pytest.raises(PhoenixKeyError) as e:
        wrap_offchain_message(network, bytes.fromhex(case["message_hex"]))
    assert e.value.code == "offchain_already_wrapped"


FLOWS = {
    "auth_v1": (encode_rp_auth_v1(**PROOF), lambda v, s: v.verify_auth_proof(**PROOF, signature=s)),
    "auth_legacy": (
        encode_legacy_concat(domain="example.test", challenge="c1", timestamp=NOW),
        lambda v, s: v.verify_auth_proof(**PROOF, signature=s),
    ),
    "intent": (
        canonical_json_bytes(INTENT),
        lambda v, s: v.verify_intent(user_did=DID, intent=INTENT, signature=s),
    ),
}


@pytest.mark.parametrize("flow", FLOWS)
@pytest.mark.parametrize("signed_for", NETWORKS)
def test_signature_is_accepted_on_its_network_only(flow, signed_for):
    message, verify = FLOWS[flow]
    signature = sign(bound(signed_for, message))
    for network in NETWORKS:
        accepted = network == signed_for and (flow != "auth_legacy" or network == "preprod")
        assert verify(verifier(network), signature).valid is accepted


@pytest.mark.parametrize("network", ["mainnet", "preview"])
def test_legacy_envelope_is_refused_off_preprod_when_constructed(network):
    with pytest.raises(PhoenixKeyError) as e:
        PhoenixKeyVerifier(network=network, accept_legacy_envelope=True)
    assert e.value.code == "legacy_envelope_preprod_only"
    PhoenixKeyVerifier(network=network, accept_legacy_envelope=False)


def test_network_is_required_when_the_api_address_is_not_the_default():
    with pytest.raises(PhoenixKeyError) as e:
        PhoenixKeyVerifier("https://x/api/v1")
    assert e.value.code == "verifier_network_required"
    for network in NETWORKS:
        PhoenixKeyVerifier("https://x/api/v1", network=network)


@pytest.mark.parametrize("args", [(), (DEFAULT_PHOENIXKEY_API_URL,), (DEFAULT_PHOENIXKEY_API_URL + "/",)])
def test_default_api_address_without_a_network_checks_preprod(args):
    pub = _KEY.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    body = json.dumps({"result": {"public_key_hex": pub.hex(), "key_role": "owner", "status": "active"}}).encode()
    v = PhoenixKeyVerifier(*args, fetch=lambda url, headers: HttpResponse(200, body), clock=lambda: NOW)
    message, verify = FLOWS["auth_v1"]
    assert verify(v, sign(bound("preprod", message))).valid is True
    assert verify(v, sign(bound("mainnet", message))).valid is False


@pytest.mark.parametrize("message", ["text", None, bytearray(b"m"), memoryview(b"m"), [1, 2]])
@pytest.mark.parametrize("network", NETWORKS)
def test_message_that_is_not_bytes_is_refused(network, message):
    with pytest.raises(PhoenixKeyError) as e:
        wrap_offchain_message(network, message)
    assert e.value.code == "offchain_message_not_bytes"


def test_legacy_proof_whose_challenge_imitates_a_mainnet_message_is_refused():
    challenge = "PHOENIXKEY_NET:mainnet:c1"
    signature = sign(encode_legacy_concat(domain="example.test", challenge=challenge, timestamp=NOW))
    result = verifier().verify_auth_proof(**{**PROOF, "challenge": challenge}, signature=signature)
    assert result.valid is False
