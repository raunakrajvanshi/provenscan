"""Every place that takes a value is listed, and each one gets a fitting test or a reason."""

from typing import Any

from provenscan.checks.rbac.api import read_api
from provenscan.checks.rbac.table import Access, load_access
from provenscan.checks.sqli.inputs import (
    InputField,
    login_forms,
    observe,
    read_inputs,
    with_sample,
)

ACCESS: Access = load_access(
    {"rules": [{"role": "nurse", "action": "read", "resource": "notes", "allow": True}]},
    [{"alias": "nurse", "role": "nurse", "clinic": 1},
     {"alias": "other", "role": "nurse", "clinic": 2}],
    [{"resource": "notes", "id": 7, "clinic": 1}],
)  # fmt: skip


def _in(where: str, name: str, kind: str = "string", **more: Any) -> dict[str, Any]:  # noqa: ANN401
    return {"in": where, "name": name, "schema": {"type": kind} | more}


def _body(**kinds: str) -> dict[str, Any]:
    fields = {name: {"type": kind} for name, kind in kinds.items()}
    return {"content": {"application/json": {"schema": {"properties": fields}}}}


DOCUMENT: dict[str, Any] = {"paths": {
    "/notes": {
        "parameters": [_in("header", "X-Clinic")],
        "get": {"tags": ["notes"], "parameters": [
            _in("query", "q"), _in("query", "sortBy", enum=["title", "id"]),
            _in("query", "page", "integer", default=1), _in("query", "filter"),
            _in("query", "open", "boolean"), _in("cookie", "theme"),
        ]},
        "post": {"tags": ["notes"], "requestBody": _body(text="string")},
    },
    "/notes/{id}": {"get": {"tags": ["notes"]}},
    "/rooms/{floor}/{room}": {"get": {}},
    "/login": {"post": {"requestBody": _body(email="string", password="string")}},
    "/sign-up": {"post": {"requestBody": _body(email="string", password="string", age="integer")}},
}}  # fmt: skip
ROUTES = read_api(DOCUMENT, ACCESS)
INPUTS = read_inputs(DOCUMENT, ROUTES, ACCESS)


def _one(name: str, method: str = "GET") -> InputField:
    return next(f for f in INPUTS if f.name == name and f.route.method == method)


def test_all_five_places_are_read() -> None:
    assert {field.location for field in INPUTS} == {"path", "query", "header", "cookie", "body"}
    assert len({(f.route.endpoint, f.location, f.name) for f in INPUTS}) == len(INPUTS)


def test_a_field_gets_the_test_that_fits_it() -> None:
    kinds = {name: _one(name).kind for name in ("q", "X-Clinic", "sortBy", "page", "filter", "id")}
    assert kinds == {"q": "text", "X-Clinic": "text", "sortBy": "sort", "page": "number",
                     "filter": "shape", "id": "shape"}  # fmt: skip
    assert _one("text", "POST").kind == "stored"


def test_ordinary_values_come_from_the_documents() -> None:
    samples = {name: _one(name).sample for name in ("sortBy", "page", "id", "q")}
    assert samples == {"sortBy": "title", "page": "1", "id": "7", "q": ""}
    assert with_sample(_one("q"), "north").sample == "north"
    assert with_sample(_one("page"), None).sample == "1"


def test_what_cannot_be_tested_has_a_reason() -> None:
    reasons = {f"{f.route.method} {f.name}": f.why_not for f in INPUTS if f.why_not}
    assert "boolean" in reasons["GET open"] and "cookie" in reasons["GET theme"]
    assert "more than one value" in reasons["GET floor"]
    assert "change data" in reasons["POST X-Clinic"] and "change data" in reasons["POST text"]
    assert not {"GET q", "GET sortBy", "GET page", "GET id"} & set(reasons)


def test_inputs_seen_in_requests_are_added_once() -> None:
    headers = {"X-Team": "a", "Content-Type": "application/json", "x-clinic": "1"}
    new = observe(INPUTS, ROUTES, "GET", "/notes?tag=red", {"q": "x", "owner": "me"}, headers)
    assert {(f.location, f.name, f.sample, f.observed) for f in new} == {
        ("query", "tag", "red", True), ("query", "owner", "me", True),
        ("header", "X-Team", "a", True),
    }  # fmt: skip
    assert "seen in a request" in str(new[0]) and new[0].route in ROUTES
    assert observe([*INPUTS, *new], ROUTES, "GET", "/notes?tag=blue", {}, {}) == []


def test_a_request_with_an_id_belongs_to_its_documented_route() -> None:
    [seen] = observe(INPUTS, ROUTES, "GET", "/notes/7", {"view": "full"}, {})
    assert seen.route.path == "/notes/{id}"
    [unknown] = observe(INPUTS, ROUTES, "GET", "/hidden", {"view": "full"}, {})
    assert unknown.route.path == "/hidden" and unknown.route not in ROUTES


def test_only_a_name_and_a_password_make_a_login_form() -> None:
    [form] = login_forms(ROUTES)
    assert (form.route.path, form.name, form.password) == ("/login", "email", "password")
