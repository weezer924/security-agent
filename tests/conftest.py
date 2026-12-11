from __future__ import annotations

from pathlib import Path

import boto3
import pytest
from botocore.stub import Stubber

FIXTURES = Path(__file__).parent / "fixtures"


class StubbedAWS:
    """aws(service) factory that hands out Stubber-backed clients, one per service."""

    def __init__(self) -> None:
        self.clients: dict[str, object] = {}
        self.stubbers: dict[str, Stubber] = {}

    def __call__(self, service: str):
        if service not in self.clients:
            client = boto3.client(service, region_name="ap-northeast-1", aws_access_key_id="x",
                                  aws_secret_access_key="x")
            self.clients[service] = client
            self.stubbers[service] = Stubber(client)
            self.stubbers[service].activate()
        return self.clients[service]

    def stub(self, service: str) -> Stubber:
        self(service)
        return self.stubbers[service]

    def assert_done(self) -> None:
        for s in self.stubbers.values():
            s.assert_no_pending_responses()


@pytest.fixture
def aws() -> StubbedAWS:
    return StubbedAWS()


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    """Rate-limit backoff must not slow the suite; record the waits instead."""
    waits: list[float] = []
    monkeypatch.setattr("security_agent.tools.cves._sleep", waits.append)
    return waits


@pytest.fixture(autouse=True)
def _hash_ips(monkeypatch):
    monkeypatch.delenv("SECURITY_AGENT_KEEP_IPS", raising=False)
