"""A gateway with a real consent store, a clock the test controls and real local web servers."""

from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from provenscan.gateway.control import Control
from provenscan.gateway.records import Records
from tests.consent_samples import LEAD, OWNER, START, request


class World:
    def __init__(self, folder: Path, port: int = 8080, **details: Any) -> None:  # noqa: ANN401
        self.now: datetime = START + timedelta(hours=1)
        self.names: dict[str, list[str]] = {"app": ["127.0.0.1"]}
        self.consent = ConsentService(Store(folder / "consent.db"), lambda: self.now)
        self.consent.set_policy("Setup", "first lead", add_lead=LEAD)
        target = {"scheme": "http", "host": "app", "port": port, "path_prefix": "/",
                  "environment": "test"}  # fmt: skip
        self.consent_id = self.consent.create(
            request(**({"targets": [target], "off_limits": ["/private"]} | details)), OWNER
        ).id
        self.consent.approve(self.consent_id, "owner", OWNER)
        self.consent.approve(self.consent_id, "security", LEAD)
        self.records = Records(folder / "gateway.db")
        self.control = Control(self.records, self.consent, clock=lambda: self.now,
                               resolve=self.resolve, allow_loopback=True)  # fmt: skip

    def resolve(self, host: str, _port: int) -> list[str]:
        if host not in self.names:
            raise OSError("no such host")
        return self.names[host]

    def wait(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)
