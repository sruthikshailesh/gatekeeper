import os
import threading
import time

import jwt
import pytest

from toolcall_gatekeeper import SQLiteReplayStore, TokenError, TokenIssuer, TokenVerifier
from toolcall_gatekeeper.tokens import generate_keys, hash_args, write_keys

ARGS = {"to": "a@acme.example", "n": 1}


def refused(verifier, token, tool="mail", args=ARGS):
    with pytest.raises(TokenError) as caught:
        verifier.verify(token, tool, args)
    return caught.value.rule


def claims(**changes):
    now = int(time.time())
    base = {
        "iss": "gatekeeper", "aud": "mail", "iat": now, "exp": now + 20,
        "jti": "x", "args_sha256": hash_args(ARGS),
    }  # fmt: skip
    return {key: value for key, value in {**base, **changes}.items() if value is not None}


def test_a_token_works_once(keys, issuer):
    verifier = TokenVerifier(keys[1])
    token = issuer.issue("mail", ARGS).value
    assert verifier.verify(token, "mail", {"n": 1, "to": "a@acme.example"})["aud"] == "mail"
    assert refused(verifier, token) == "token_already_used"


def test_a_token_is_tied_to_its_tool_and_arguments(keys, issuer):
    verifier = TokenVerifier(keys[1])
    token = issuer.issue("mail", ARGS).value
    assert refused(verifier, token, tool="pay") == "wrong_tool"
    assert refused(verifier, token, args={**ARGS, "to": "b@evil.example"}) == "args_changed"
    assert refused(verifier, token, args={**ARGS, "bcc": "b@evil.example"}) == "args_changed"
    verifier.verify(token, "mail", ARGS)  # failed attempts did not use it up


def test_missing_expired_and_forged_tokens(keys):
    verifier = TokenVerifier(keys[1])
    private = keys[0]
    now = int(time.time())
    assert refused(verifier, None) == "missing_token"
    assert refused(verifier, "not.a.token") == "invalid_token"
    old = jwt.encode(claims(iat=now - 40, exp=now - 20), private, algorithm="RS256")
    assert refused(verifier, old) == "token_expired"
    long = jwt.encode(claims(exp=now + 3600), private, algorithm="RS256")
    assert refused(verifier, long) == "invalid_token"
    other = jwt.encode(claims(), generate_keys()[0], algorithm="RS256")
    assert refused(verifier, other) == "invalid_token"
    unsigned = jwt.encode(claims(), None, algorithm="none")
    assert refused(verifier, unsigned) == "invalid_token"
    for claim in ("jti", "exp", "iat", "iss", "args_sha256"):
        partial = jwt.encode(claims(**{claim: None}), private, algorithm="RS256")
        assert refused(verifier, partial) == "invalid_token", claim


def test_the_public_key_cannot_be_used_as_a_shared_secret(keys):
    """The classic RS256 to HS256 confusion attack."""
    import base64
    import hashlib
    import hmac
    import json

    def encode(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    head = encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = encode(json.dumps(claims()).encode())
    signature = encode(hmac.new(keys[1], head + b"." + body, hashlib.sha256).digest())
    forged = b".".join([head, body, signature]).decode()
    assert refused(TokenVerifier(keys[1]), forged) == "invalid_token"


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_only_one_of_many_simultaneous_uses_wins(keys, issuer, tmp_path, kind):
    store = SQLiteReplayStore(tmp_path / "used.db") if kind == "sqlite" else None
    verifier = TokenVerifier(keys[1], store)
    token = issuer.issue("mail", ARGS).value
    wins, start = [], threading.Barrier(12)

    def attempt():
        start.wait()
        try:
            wins.append(verifier.verify(token, "mail", ARGS))
        except TokenError:
            pass

    threads = [threading.Thread(target=attempt) for _ in range(12)]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    assert len(wins) == 1


def test_sqlite_store_survives_a_restart(keys, issuer, tmp_path):
    token = issuer.issue("mail", ARGS).value
    TokenVerifier(keys[1], SQLiteReplayStore(tmp_path / "used.db")).verify(token, "mail", ARGS)
    again = TokenVerifier(keys[1], SQLiteReplayStore(tmp_path / "used.db"))
    assert refused(again, token) == "token_already_used"


def test_token_life_is_capped(keys):
    for ttl in (0, 31):
        with pytest.raises(ValueError):
            TokenIssuer(keys[0], ttl_seconds=ttl)


def test_keys_are_private_and_never_overwritten(tmp_path):
    private, _ = write_keys(tmp_path)
    if os.name == "posix":
        assert private.stat().st_mode & 0o077 == 0
    with pytest.raises(FileExistsError):
        write_keys(tmp_path)


def test_small_clock_differences_are_fine(keys):
    now = int(time.time())
    ahead = jwt.encode(claims(iat=now + 1, exp=now + 21), keys[0], algorithm="RS256")
    TokenVerifier(keys[1]).verify(ahead, "mail", ARGS)
    far = jwt.encode(claims(iat=now + 60, exp=now + 80), keys[0], algorithm="RS256")
    assert refused(TokenVerifier(keys[1]), far) == "invalid_token"


def test_only_rsa_keys_are_accepted():
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
    with pytest.raises(ValueError):
        TokenIssuer(pem)
