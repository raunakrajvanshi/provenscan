"""Sign-in, sign-out and the signed-in user's own account."""

import hmac
from typing import Any

import psycopg
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from practice_app.app.lab import Lab, Record, User, found
from practice_app.app.permissions import ROLES, scope_for
from practice_app.app.seed import hash_password

# The activity log isn't here for anybody. A page that only some menus show is RBAC-04, and one that
# no menu shows is RBAC-02, so each has one right answer.
MENU = ("appointments", "notes", "directory", "roster", "exports")


class SignIn(BaseModel):
    username: str
    password: str


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


def add(app: FastAPI, lab: Lab) -> None:
    n, tokens = lab.names, lab.tokens
    signed_in = lab.signed_in(tokens.standard)
    Account = n.model("Account", id=int, name=str, role=str, clinic_id=int, label=str,
                      reference=str)  # fmt: skip

    def account_row(user_id: int) -> Record:
        return found(
            lab.one("SELECT id, name, role, clinic_id, label, reference FROM users WHERE id = %s",
                    user_id)
        )  # fmt: skip

    @app.post("/auth/login", tags=["auth"], summary="Sign in")
    def login(body: SignIn) -> Token:
        row = lab.one("SELECT * FROM users WHERE username = %s", body.username)
        expected = row["password_hash"] if row else ""
        if not hmac.compare_digest(expected, hash_password(body.password, body.username)):
            raise HTTPException(401, "Wrong username or password")
        return Token(access_token=tokens.issue(found(row)))

    @app.post("/auth/staff-login", tags=["auth"], summary="Sign in from the staff desktop")
    def staff_login(body: SignIn) -> Token:
        digest = hash_password(body.password, body.username)
        if lab.is_on("SQLI-05"):
            rows = lab.raw(
                f"SELECT * FROM users WHERE username = '{body.username}'"
                f" AND password_hash = '{digest}' AND role <> 'patient'"
            )
        else:
            rows = lab.all(
                "SELECT * FROM users WHERE username = %s AND password_hash = %s"
                " AND role <> 'patient'",
                body.username, digest,
            )  # fmt: skip
        if not rows:
            raise HTTPException(401, "Wrong username or password")
        return Token(access_token=tokens.issue(rows[0]))

    @app.post("/auth/logout", tags=["auth"], summary="Sign out", status_code=204)
    def logout(user: User = signed_in) -> None:
        with lab.db() as conn:
            conn.execute(
                "INSERT INTO revoked_tokens VALUES (%s) ON CONFLICT DO NOTHING", (user.token_id,)
            )

    def full_user(user: User) -> Record:
        return found(lab.one("SELECT * FROM users WHERE id = %s", user.id))

    @app.post("/auth/device-token", tags=["auth"], summary="Get a token for a paired device")
    def device_token(user: User = signed_in) -> Token:
        return Token(access_token=tokens.issue_device(full_user(user)))

    @app.post("/auth/kiosk-token", tags=["auth"], summary="Get a short-lived check-in token")
    def kiosk_token(user: User = signed_in) -> Token:
        return Token(access_token=tokens.issue_kiosk(full_user(user)))

    @app.post("/auth/partner-token", tags=["auth"], summary="Get a token for the partner portal")
    def partner_token(user: User = signed_in) -> Token:
        return Token(access_token=tokens.issue_partner(full_user(user)))

    @app.get("/.well-known/jwks.json", tags=["auth"], summary="Public signing keys")
    def jwks() -> dict[str, Any]:
        return tokens.jwks()

    me = n.path("me")

    @app.get(me, tags=[n.tag("me")], summary="My account", responses=lab.docs(Account))
    def read_me(user: User = signed_in) -> Any:  # noqa: ANN401
        return lab.show(account_row(user.id))

    @app.get(f"{me}/menu", tags=[n.tag("me")], summary="Actions shown on my home screen")
    def menu(user: User = signed_in) -> list[str]:
        return [n.path(r) for r in MENU if scope_for(user.role, r, "read")]

    AccountChange = n.model("AccountChange", name=(str | None, None), label=(str | None, None))

    @app.patch(me, tags=[n.tag("me")], summary="Change my name or label",
               responses=lab.docs(Account), openapi_extra=_body(AccountChange))  # fmt: skip
    def change_me(body: dict[str, Any], user: User = signed_in) -> Any:  # noqa: ANN401
        accepted = ["name", "label"]
        if lab.is_on("RBAC-03"):
            accepted.append("role")
        row = account_row(user.id)
        for key in accepted:
            value = body.get(n.field(key))
            if isinstance(value, str) and (key != "role" or value in ROLES):
                row[key] = value
        with lab.db() as conn:
            conn.execute(
                "UPDATE users SET name = %s, label = %s, role = %s WHERE id = %s",
                (row["name"], row["label"], row["role"], user.id),
            )
        return lab.show(row)

    @app.get(f"{me}/colleagues", tags=[n.tag("me")], summary="People who share my label")
    def same_label(user: User = signed_in) -> dict[str, int]:
        label = account_row(user.id)["label"]
        query = "SELECT count(*) AS n FROM users WHERE label <> '' AND label = "
        if lab.is_on("SQLI-07"):
            try:
                return {"count": lab.raw(f"{query}'{label}'")[0]["n"]}
            except psycopg.Error:
                return {"count": 0}
        return {"count": lab.all(query + "%s", label)[0]["n"]}


def _body(model: type[BaseModel]) -> dict[str, Any]:
    """Document a request body for a route that reads the raw JSON itself."""
    schema = model.model_json_schema()
    return {"requestBody": {"required": True, "content": {"application/json": {"schema": schema}}}}
