"""Search and lookup routes. Most of the SQL loopholes are planted here."""

from contextlib import suppress
from typing import Annotated, Any

import psycopg
from fastapi import FastAPI, HTTPException, Query

from practice_app.app.lab import Lab, User


def add(app: FastAPI, lab: Lab) -> None:
    n = lab.names
    signed_in = lab.signed_in(lab.tokens.standard)
    Person = n.model("Person", id=int, name=str, reference=str)

    @app.get(n.path("doctors"), tags=[n.tag("doctors")], summary="Find doctors by clinic code",
             responses=lab.docs(Person, many=True))  # fmt: skip
    def find_doctors(clinic: Annotated[str, Query()], me: User = signed_in) -> Any:  # noqa: ANN401
        query = (
            "SELECT u.id, u.name, u.reference FROM users u JOIN clinics c ON c.id = u.clinic_id"
            " WHERE u.role = 'doctor' AND c.code = "
        )
        if not lab.is_on("SQLI-01"):
            return lab.show(lab.all(query + "%s", clinic))
        try:
            return lab.show(lab.raw(f"{query}'{clinic}'"))
        except psycopg.Error as error:
            raise HTTPException(500, f"Database error: {error}") from error

    @app.get(n.path("clinics") + "/exists", tags=[n.tag("clinics")],
             summary="Check whether a clinic code is in use")  # fmt: skip
    def clinic_exists(code: Annotated[str, Query()], me: User = signed_in) -> dict[str, bool]:
        query = "SELECT id FROM clinics WHERE code = "
        if not lab.is_on("SQLI-02"):
            return {"exists": bool(lab.all(query + "%s", code))}
        try:
            return {"exists": bool(lab.raw(f"{query}'{code}'"))}
        except psycopg.Error:
            return {"exists": False}

    @app.get(n.path("availability"), tags=[n.tag("availability")],
             summary="Ask to be told about free times at a clinic")  # fmt: skip
    def availability(clinic: Annotated[str, Query()], me: User = signed_in) -> dict[str, str]:
        query = "SELECT count(*) AS n FROM clinics WHERE code = "
        if lab.is_on("SQLI-03"):
            with suppress(psycopg.Error):
                lab.raw(f"{query}'{clinic}'")
        else:
            lab.all(query + "%s", clinic)
        return {"status": "received"}

    @app.get(n.path("directory"), tags=[n.tag("directory")], summary="Search patients by name",
             responses=lab.docs(Person, many=True))  # fmt: skip
    def directory(q: Annotated[str, Query()], me: User = signed_in) -> Any:  # noqa: ANN401
        lab.allow(me, "directory")
        query = f"SELECT id, name, reference FROM patients WHERE clinic_id = {me.clinic_id}"
        if not lab.is_on("SQLI-04"):
            return lab.show(lab.all(query + " AND name ILIKE %s", f"%{q}%"))
        try:
            return lab.show(lab.raw(f"{query} AND name ILIKE '%{q}%'"))
        except psycopg.Error as error:
            raise HTTPException(400, "Could not search") from error
