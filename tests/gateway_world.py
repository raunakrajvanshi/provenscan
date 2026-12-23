"""A gateway with a real consent store, a clock the test controls and real local web servers."""

from collections.abc import Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import SecretStr

from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from provenscan.gateway.accounts import Account, Accounts, SignIn
from provenscan.gateway.control import Control
from provenscan.gateway.engine import Gateway
from provenscan.gateway.models import GatewayResult, Limits
from provenscan.gateway.records import Records
from provenscan.gateway.sender import Sender, send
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


PASSWORD = "Lab-12 & <secret>"
TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"


class Live(World):
    """The same, with a gateway in front and one run started."""

    def __init__(
        self, folder: Path, port: int, *, sender: Sender = send,
        people: Mapping[str, tuple[str, str]] | None = None, key_host: str = "",
        **details: Any,  # noqa: ANN401
    ) -> None:  # fmt: skip
        super().__init__(folder, port, **details)
        self.url = f"http://app:{port}"
        accounts = Accounts(
            key_host=key_host,
            sign_in=SignIn(url=f"{self.url}/login"),
            accounts={
                alias: Account(username=name, password=SecretStr(password))
                for alias, (name, password) in (people or {"nurse": ("nurse.1", PASSWORD)}).items()
            },
        )
        self.gateway = Gateway(
            self.records, self.consent, accounts, clock=lambda: self.now,
            resolve=self.resolve, sender=sender, allow_loopback=True,
        )  # fmt: skip
        self.run = self.control.start_run(self.consent_id, OWNER, Limits(per_second=10)).id

    def ask(self, path: str = "/", method: str = "GET", **more: Any) -> GatewayResult:  # noqa: ANN401
        url = path if "://" in path else self.url + path
        self.wait(1)  # so that the rate limit only matters where a test wants it to
        request = {"run_id": self.run, "check_id": "RBAC-01", "method": method, "url": url}
        return self.gateway.handle(request | more)

    def log(self) -> list[dict[str, Any]]:
        with self.records.open() as db:
            return db.entries()
