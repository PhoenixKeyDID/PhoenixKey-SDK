"""Runs the sign-in sample of README.md, so the guide cannot drift from what it promises."""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from phoenixkey_sdk import AppTokenVerifier, HttpResponse, PhoenixKeyError

README = Path(__file__).parent.parent / "README.md"


@pytest.fixture
def sample(vectors):
    """The sample, executed as printed; only its key source, clock and own names are replaced."""
    section = README.read_text(encoding="utf-8").split("## Verify an `app_token`\n", 1)[1]
    code = re.search(r"```python\n(.*?)\n```\n", section, re.S).group(1)
    ns: dict = {}
    exec(compile(code, str(README), "exec"), ns)  # noqa: S102

    cases = {c["name"]: c for c in vectors["app_token"]}
    good = cases["server_claims_jti_subject_type_scope"]
    clock = SimpleNamespace(now=good["now"])
    body = good["jwks_response"]["body"].encode("utf-8")
    ns["tokens"] = AppTokenVerifier(
        vectors["meta"]["api_url"],
        fetch=lambda url, headers: HttpResponse(200, body),
        clock=lambda: clock.now,
        on_warning=lambda message: None,
    )
    ns["time"] = SimpleNamespace(time=lambda: clock.now)
    ns["MY_SERVICE_DID"] = good["expected_aud"]
    printed_issuer = ns["ISSUER"]
    ns["ISSUER"] = good["expected"]["claims"]["iss"]
    return SimpleNamespace(ns=ns, cases=cases, good=good, clock=clock, printed_issuer=printed_issuer)


def test_a_sign_in_token_works_once(sample):
    sign_in, claims = sample.ns["sign_in"], sample.good["expected"]["claims"]
    assert sign_in(sample.good["token"]) == {"user_id": claims["sub"], "can_sign": True}
    # Still inside its lifetime, so only the jti check can refuse it.
    sample.clock.now = claims["exp"] - 1
    with pytest.raises(PermissionError, match="already used"):
        sign_in(sample.good["token"])
    # Past exp the entry is no longer needed: verify itself refuses the token.
    sample.clock.now = claims["exp"]
    with pytest.raises(PhoenixKeyError) as ei:
        sign_in(sample.good["token"])
    assert ei.value.code == "token_expired"


def test_a_cross_app_token_is_not_a_sign_in(sample):
    token = sample.cases["cross_app_token_gid"]["token"]
    sample.ns["tokens"].verify(token, sample.ns["MY_SERVICE_DID"])  # verify alone accepts it
    with pytest.raises(PermissionError, match="cross-app"):
        sample.ns["sign_in"](token)
    assert sample.ns["seen"] == {}


def test_a_token_without_jti_is_refused(sample):
    with pytest.raises(PermissionError, match="without jti"):
        sample.ns["sign_in"](sample.cases["valid_owner"]["token"])


def test_a_token_from_another_issuer_is_refused(sample):
    sample.ns["ISSUER"] = "https://other.example"
    with pytest.raises(PermissionError, match="another issuer"):
        sample.ns["sign_in"](sample.good["token"])


def test_a_fractional_exp_does_not_reopen_the_token(sample):
    # verify compares whole seconds, so the entry must live as long as verify accepts.
    real, good = sample.ns["tokens"], sample.good
    claims = dataclasses.replace(real.verify(good["token"], good["expected_aud"]), exp=good["now"] + 0.5)
    sample.ns["tokens"] = SimpleNamespace(verify=lambda token, expected_aud: claims)
    sample.ns["sign_in"](good["token"])
    sample.clock.now = good["now"] + 0.7
    with pytest.raises(PermissionError, match="already used"):
        sample.ns["sign_in"](good["token"])


@pytest.mark.parametrize("subject_type", ["org", "service", None])
def test_only_a_person_signs_in(sample, subject_type):
    real, good = sample.ns["tokens"], sample.good
    claims = dataclasses.replace(real.verify(good["token"], good["expected_aud"]), subject_type=subject_type)
    sample.ns["tokens"] = SimpleNamespace(verify=lambda token, expected_aud: claims)
    with pytest.raises(PermissionError, match="not a person"):
        sample.ns["sign_in"](good["token"])


def test_the_printed_issuer_is_the_one_in_the_main_readme(sample):
    main = README.parent.parent / "README.md"
    assert f"| `iss` | `{sample.printed_issuer}` |" in main.read_text(encoding="utf-8")
