"""Generated data only. Every record carries a unique canary marker in `reference`."""

import hashlib
import hmac
import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from practice_app.app.permissions import Role

CLINICS = ((1, "NORTH", "Northgate Clinic"), (2, "SOUTH", "Southfield Clinic"))
PATIENTS_PER_CLINIC = 4
SERVICE_KINDS = (
    "reports", "billing", "messages", "devices", "documents", "checkin", "timeline", "lab_results",
)  # fmt: skip
_FIRST = ("Ada", "Bruno", "Chloe", "Dev", "Esme", "Farid", "Greta", "Hugo", "Iris", "Jonas")
_LAST = ("Alder", "Birch", "Cedar", "Elm", "Hazel", "Juniper", "Larch", "Maple", "Rowan", "Willow")
_DRUGS = ("Examplol", "Testamine", "Samplazine", "Mockitol")
_START = datetime(2030, 1, 7, 9, tzinfo=UTC)


@dataclass(frozen=True)
class Account:
    alias: str
    username: str
    password: str
    role: Role
    clinic_id: int
    patient_id: int | None


def canary(seed: int, table: str, key: int) -> str:
    digest = hashlib.sha256(f"{seed}:{table}:{key}".encode()).hexdigest()
    return f"REF-{digest[:14].upper()}"


def _password(seed: int, username: str) -> str:
    """Lab-only password. It is derived from the seed so the builder and the app agree on it."""
    return "Lab-" + hmac.new(f"lab-{seed}".encode(), username.encode(), "sha256").hexdigest()[:16]


def accounts(seed: int) -> list[Account]:
    result: list[Account] = []

    def add(alias: str, role: Role, clinic: int, patient: int | None = None) -> None:
        username = f"{alias}.{seed}"
        result.append(Account(alias, username, _password(seed, username), role, clinic, patient))

    for clinic, code, _ in CLINICS:
        side = code.lower()
        for n in range(PATIENTS_PER_CLINIC):
            pid = (clinic - 1) * PATIENTS_PER_CLINIC + n + 1
            add(f"patient_{side}_{n + 1}", "patient", clinic, pid)
        add(f"nurse_{side}", "nurse", clinic)
        add(f"doctor_{side}", "doctor", clinic)
        add(f"spare_doctor_{side}", "doctor", clinic)
        add(f"admin_{side}", "admin", clinic)
    return result


def shared_records() -> list[tuple[str, int, int, int]]:
    """Two patients' records in each clinic, as (resource, id, clinic, patient).

    An owner names these for the tester. They're the same in every app, so they say nothing."""
    found: list[tuple[str, int, int, int]] = []
    for clinic, _, _ in CLINICS:
        for pid in ((clinic - 1) * PATIENTS_PER_CLINIC + n for n in (1, 2)):
            found.append(("appointments", (pid - 1) * 2 + 1, clinic, pid))
            found += [(name, pid, clinic, pid) for name in ("notes", "patients", "prescriptions")]
    return found


def hash_password(password: str, username: str) -> str:
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), username.encode(), 20_000)
    return salted.hex()


Row = tuple[object, ...]


def rows(seed: int) -> dict[str, tuple[str, list[Row]]]:
    """Return {table: (columns, rows)} in an order that respects foreign keys."""
    rng = random.Random(f"data-{seed}")
    people = [f"{a} {b}" for a in _FIRST for b in _LAST]
    rng.shuffle(people)
    users = accounts(seed)
    clinics: list[Row] = [(i, c, n, canary(seed, "clinics", i)) for i, c, n in CLINICS]
    patients: list[Row] = []
    appointments: list[Row] = []
    notes: list[Row] = []
    prescriptions: list[Row] = []
    audit: list[Row] = []
    services: list[Row] = []
    for clinic, _, _ in CLINICS:
        for n in range(PATIENTS_PER_CLINIC):
            pid = (clinic - 1) * PATIENTS_PER_CLINIC + n + 1
            national = f"FAKE-{rng.randrange(10**6):06}"
            patients.append(
                (pid, clinic, people[pid], national, f"Sample staff remark {pid}",
                 canary(seed, "patients", pid))
            )  # fmt: skip
            for k in range(2):
                key = (pid - 1) * 2 + k + 1
                when = _START + timedelta(days=rng.randrange(40), hours=k)
                appointments.append(
                    (key, clinic, pid, f"Check-up {key}", when, canary(seed, "appointments", key))
                )
            notes.append((pid, clinic, pid, f"Sample note {pid}", canary(seed, "notes", pid)))
            prescriptions.append(
                (pid, clinic, pid, rng.choice(_DRUGS), f"{rng.randrange(1, 9) * 5} mg",
                 canary(seed, "prescriptions", pid))
            )  # fmt: skip
        for n in range(3):
            key = (clinic - 1) * 3 + n + 1
            audit.append((key, clinic, f"Sample event {key}", canary(seed, "audit", key)))
        for i, kind in enumerate(SERVICE_KINDS):
            key = (clinic - 1) * len(SERVICE_KINDS) + i + 1
            title = f"Sample {kind.replace('_', ' ')} item {key}"
            services.append((key, clinic, kind, title, canary(seed, "service_records", key)))
    user_rows: list[Row] = [
        (i, a.username, hash_password(a.password, a.username), a.role, a.clinic_id, a.patient_id,
         people[-i], "", canary(seed, "users", i))
        for i, a in enumerate(users, 1)
    ]  # fmt: skip
    return {
        "clinics": ("id, code, name, reference", clinics),
        "patients": ("id, clinic_id, name, national_id, risk_note, reference", patients),
        "users": (
            "id, username, password_hash, role, clinic_id, patient_id, name, label, reference",
            user_rows,
        ),
        "appointments": ("id, clinic_id, patient_id, title, starts_at, reference", appointments),
        "notes": ("id, clinic_id, patient_id, body, reference", notes),
        "prescriptions": ("id, clinic_id, patient_id, drug, dose, reference", prescriptions),
        "audit": ("id, clinic_id, title, reference", audit),
        "service_records": ("id, clinic_id, kind, title, reference", services),
    }
