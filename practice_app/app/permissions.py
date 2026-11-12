"""Who may do what. This is the single source for the app and for the tester's permission table."""

from collections.abc import Iterator
from typing import Literal, TypedDict

Role = Literal["patient", "nurse", "doctor", "admin"]
Scope = Literal["own", "own_clinic", "any"]
ROLES: tuple[Role, ...] = ("patient", "nurse", "doctor", "admin")

_STAFF: dict[Role, Scope] = {"nurse": "own_clinic", "doctor": "own_clinic", "admin": "own_clinic"}
_EVERYONE: dict[Role, Scope] = {"patient": "own_clinic", **_STAFF}

# (resource, action) -> the roles that are allowed, and how far their access reaches.
GRANTS: dict[tuple[str, str], dict[Role, Scope]] = {
    ("appointments", "read"): {"patient": "own", **_STAFF},
    ("audit", "read"): {"admin": "own_clinic"},
    ("availability", "read"): {role: "any" for role in ROLES},
    ("billing", "read"): _EVERYONE,
    ("checkin", "read"): _EVERYONE,
    ("clinics", "read"): {role: "any" for role in ROLES},
    ("devices", "read"): _EVERYONE,
    ("directory", "read"): _STAFF,
    ("doctors", "read"): {role: "any" for role in ROLES},
    ("documents", "read"): _EVERYONE,
    ("exports", "read"): {"admin": "own_clinic"},
    ("lab_results", "read"): _EVERYONE,
    ("me", "read"): {role: "own" for role in ROLES},
    ("me", "update"): {role: "own" for role in ROLES},
    ("messages", "read"): _EVERYONE,
    ("notes", "read"): {"nurse": "own_clinic", "doctor": "own_clinic"},
    ("patients", "read"): {"patient": "own", **_STAFF},
    ("prescriptions", "read"): {"patient": "own", **_STAFF},
    ("prescriptions", "create"): {"doctor": "own_clinic"},
    ("prescriptions", "update"): {"doctor": "own_clinic"},
    ("prescriptions", "delete"): {"doctor": "own_clinic"},
    ("reports", "read"): _EVERYONE,
    ("roster", "read"): {"doctor": "own_clinic", "admin": "own_clinic"},
    ("timeline", "read"): _EVERYONE,
    ("users", "update_role"): {"admin": "own_clinic"},
}
# Fields that only some roles may receive.
PRIVATE_FIELDS: dict[str, dict[str, tuple[Role, ...]]] = {
    "patients": {"national_id": ("doctor", "admin"), "risk_note": ("doctor", "admin")},
}


class Rule(TypedDict):
    role: Role
    action: str
    resource: str
    scope: str
    allow: bool


def scope_for(role: str, resource: str, action: str) -> Scope | None:
    """Return how far a role's access reaches, or None when it isn't allowed."""
    grants: dict[str, Scope] = {**GRANTS[(resource, action)]}
    return grants.get(role)


def full_table() -> Iterator[Rule]:
    """Every role and action, with denials written out so that nothing is left unclear."""
    for (resource, action), allowed in GRANTS.items():
        for role in ROLES:
            scope = allowed.get(role)
            yield Rule(
                role=role,
                action=action,
                resource=resource,
                scope=scope or "any",
                allow=scope is not None,
            )
