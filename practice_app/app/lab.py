"""What every route needs: settings, names, tokens, the signed-in user and the access rules."""

from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Annotated, Any, cast

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from practice_app.app.db import Connection, connect
from practice_app.app.naming import Naming
from practice_app.app.permissions import scope_for
from practice_app.app.settings import Settings
from practice_app.app.verifiers import Claims, TokenError, TokenService

Record = dict[str, Any]
bearer = HTTPBearer(auto_error=False, description="Token from the sign-in route")
Credentials = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]


@dataclass(frozen=True)
class User:
    id: int
    username: str
    role: str
    token_role: str
    clinic_id: int
    patient_id: int | None
    token_id: str


class Lab:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.names = Naming(settings.flaws.seed)
        self.tokens = TokenService(settings.flaws, settings.kiosk_ttl, self._is_revoked)

    def is_on(self, entry_id: str) -> bool:
        return self.settings.flaws.is_on(entry_id)

    def db(self) -> AbstractContextManager[Connection]:
        return connect(self.settings.dsn)

    def one(self, query: str, *values: object) -> Record | None:
        with self.db() as conn:
            return conn.execute(query.encode(), values).fetchone()

    def all(self, query: str, *values: object) -> list[Record]:
        with self.db() as conn:
            return conn.execute(query.encode(), values).fetchall()

    def raw(self, query: str) -> list[Record]:
        """Run finished query text with no parameters. Planted SQL loopholes use this."""
        with self.db() as conn:
            return conn.execute(query.encode()).fetchall()

    def _is_revoked(self, token_id: str) -> bool:
        return self.one("SELECT 1 AS hit FROM revoked_tokens WHERE jti = %s", token_id) is not None

    def signed_in(self, verify: Callable[[str], Claims]) -> Any:  # noqa: ANN401
        """Build a dependency that checks a token with the given verifier."""

        def current_user(credentials: Credentials) -> User:
            if credentials is None:
                raise HTTPException(401, "Sign in first")
            try:
                claims = verify(credentials.credentials)
            except TokenError as error:
                raise HTTPException(401, "Invalid token") from error
            row = self.one("SELECT * FROM users WHERE username = %s", str(claims.get("sub")))
            if row is None:
                raise HTTPException(401, "Invalid token")
            return User(
                id=row["id"], username=row["username"], role=row["role"],
                token_role=str(claims.get("role")), clinic_id=row["clinic_id"],
                patient_id=row["patient_id"], token_id=str(claims["jti"]),
            )  # fmt: skip

        return Depends(current_user)

    def allow(
        self, user: User, resource: str, action: str = "read", row: Record | None = None
    ) -> None:
        """Apply the permission table. Raise 403 for a role, 404 for a record out of reach."""
        scope = scope_for(user.role, resource, action)
        if scope is None:
            raise HTTPException(403, "Not allowed")
        if row is None or scope == "any":
            return
        same_clinic = row["clinic_id"] == user.clinic_id
        if not same_clinic or (scope == "own" and row["patient_id"] != user.patient_id):
            raise HTTPException(404, "Not found")

    def body(self, model: type[BaseModel]) -> Any:  # noqa: ANN401 - FastAPI's own return type
        """Read a request body that uses this variant's names, as a dict of internal names."""

        def read(body: BaseModel) -> Record:
            return self.names.read(body)

        read.__annotations__["body"] = model
        return Depends(read)

    def show(self, value: Any) -> Any:  # noqa: ANN401 - any JSON value
        return self.names.show(value)

    def docs(self, model: type[BaseModel], *, many: bool = False) -> dict[int | str, Any]:
        """Describe a reply in the OpenAPI file without filtering what the route returns."""
        return {200: {"model": cast(Any, list[model]) if many else model}}


def found(row: Record | None) -> Record:
    if row is None:
        raise HTTPException(404, "Not found")
    return row
