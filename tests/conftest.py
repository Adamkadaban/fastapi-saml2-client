from datetime import UTC, datetime, timedelta

import pytest
from idp import ACS_URL, SLO_URL, SP_ENTITY_ID, AssertionSpec, FakeIdP

from fastapi_saml2_client import KeyPair
from fastapi_saml2_client.metadata import parse_idp_metadata
from fastapi_saml2_client.validation import ExpectedLogin, ReceiverPolicy

NOW = datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC)
REQUEST_ID = "_request"


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> None:
        self.now += timedelta(**kwargs)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture(scope="session")
def idp() -> FakeIdP:
    return FakeIdP(KeyPair.generate("idp", bits=2048))


@pytest.fixture(scope="session")
def sp_key() -> KeyPair:
    return KeyPair.generate("sp", bits=2048)


@pytest.fixture(scope="session")
def other_key() -> KeyPair:
    """A valid key that nobody trusts."""
    return KeyPair.generate("mallory", bits=2048)


@pytest.fixture(scope="session")
def idp_metadata(idp):
    return parse_idp_metadata(idp.metadata().encode())


@pytest.fixture(scope="session")
def policy(sp_key) -> ReceiverPolicy:
    return ReceiverPolicy(entity_id=SP_ENTITY_ID, acs_url=ACS_URL, slo_url=SLO_URL, keys=(sp_key,))


@pytest.fixture
def expected() -> ExpectedLogin:
    return ExpectedLogin(request_id=REQUEST_ID, issued_at=NOW)


@pytest.fixture
def spec() -> AssertionSpec:
    return AssertionSpec(now=NOW, in_response_to=REQUEST_ID)
