"""Local accounts for the site, and who may open which report."""

import hashlib
import hmac
import os
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from provenscan.consent.approvals import plain_name, same_person
from provenscan.consent.service import ConsentRecord, ConsentService
from provenscan.consent.store import Entry, History, Store

SHORTEST = 12
_ACCOUNT, _DEVELOPERS = "account:", "developers:"


class ReportError(Exception):
    """This can't be shown or changed. The message says why."""


def _stretch(password: str, salt: bytes) -> str:
    """Slow on purpose, so that guessing passwords from a stolen file takes long."""
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()


class People:
    def __init__(
        self, store: Store, consent: ConsentService,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:  # fmt: skip
        self._store, self._consent, self._clock = store, consent, clock

    # Accounts

    def set_account(self, name: str, password: str, by: str, *, leader: bool = False) -> None:
        """Create an account, or replace its password and role."""
        if not name.strip() or not by.strip():
            raise ReportError("a name is needed")
        if len(password) < SHORTEST:
            raise ReportError(f"a password needs at least {SHORTEST} characters")
        salt = os.urandom(16)
        body = {"name": name.strip(), "salt": salt.hex(), "hash": _stretch(password, salt),
                "leader": leader}  # fmt: skip
        self._save(_ACCOUNT + plain_name(name), by, "set account", body)

    def remove_account(self, name: str, by: str) -> None:
        if not self._account(name):
            raise ReportError(f"there is no account for {name}")
        self._save(_ACCOUNT + plain_name(name), by, "remove account", {"name": name.strip()})

    def sign_in(self, name: str, password: str) -> str | None:
        """The name of the account, or None. An unknown name takes just as long."""
        account = self._account(name) or {"salt": "00" * 16, "hash": ""}
        right = hmac.compare_digest(
            _stretch(password, bytes.fromhex(account["salt"])), account["hash"]
        )
        return account["name"] if right else None

    def exists(self, name: str) -> bool:
        return self._account(name) is not None

    def _account(self, name: str) -> dict[str, Any] | None:
        with self._store.open() as history:
            entry = history.latest(_ACCOUNT + plain_name(name))
        return entry.body if entry and "hash" in entry.body else None

    # Roles

    def in_security(self, name: str) -> bool:
        return any(same_person(name, lead) for lead in self._consent.security_leads())

    def sees_all_totals(self, name: str) -> bool:
        account = self._account(name)
        return bool(account and account["leader"]) or self.in_security(name)

    def permission(self, project: str) -> ConsentRecord | None:
        """The newest one with every approval. Anyone could write their own name in a draft."""
        found = [one for one in self._consent.records()
                 if one.details.project == project and not one.missing]  # fmt: skip
        return found[-1] if found else None

    def developers(self, project: str) -> tuple[str, ...]:
        with self._store.open() as history:
            return _developers(history, project)

    def may_open(self, name: str, project: str) -> bool:
        """Details are only for the owner, the named developers and the security team."""
        permission = self.permission(project)
        if not permission or not self.exists(name):
            return False
        named = (permission.details.owner, *self.developers(project))
        return self.in_security(name) or any(same_person(name, one) for one in named)

    def set_developer(self, project: str, name: str, by: str, *, allowed: bool = True) -> None:
        permission = self.permission(project)
        if not permission:
            raise ReportError(f"there is no approved permission for {project!r}")
        if not same_person(by, permission.details.owner) and not self.in_security(by):
            raise ReportError("only the owner or a security lead can do this")
        if not name.strip():
            raise ReportError("a name is needed")
        with self._store.open() as history:
            others = [one for one in _developers(history, project) if not same_person(one, name)]
            names = [*others, name.strip()] if allowed else others
            self._append(history, _DEVELOPERS + project, by, "developers", {"names": names})

    # The log

    def log(self, who: str, action: str, project: str = "") -> None:
        """Every view, download and refusal. If this fails, nothing may be shown."""
        self._save("view", who or "nobody", action, {"project": project})

    def views(self) -> list[Entry]:
        with self._store.open() as history:
            return history.entries("view")

    def _save(self, name: str, by: str, action: str, body: dict[str, Any]) -> None:
        with self._store.open() as history:
            self._append(history, name, by, action, body)

    def _append(
        self, history: History, name: str, by: str, action: str, body: dict[str, Any]
    ) -> None:
        history.append(name, self._clock(), by.strip(), action, "", body)


def _developers(history: History, project: str) -> tuple[str, ...]:
    entry = history.latest(_DEVELOPERS + project)
    return tuple(entry.body["names"]) if entry else ()
