import pytest

from toolcall_gatekeeper import TokenIssuer
from toolcall_gatekeeper.tokens import generate_keys


@pytest.fixture(scope="session")
def keys():
    return generate_keys()


@pytest.fixture
def issuer(keys):
    return TokenIssuer(keys[0])
