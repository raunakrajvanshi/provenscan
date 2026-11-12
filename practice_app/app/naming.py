"""Seeded route and field names, so that each variant looks like a different product."""

import random
from typing import Any, cast

from pydantic import BaseModel, create_model

PATHS: dict[str, tuple[str, ...]] = {
    "appointments": ("appointments", "visits", "bookings"),
    "audit": ("audit-log", "activity-history", "event-trail"),
    "availability": ("availability", "open-slots", "free-times"),
    "billing": ("billing", "invoices", "statements"),
    "checkin": ("check-in", "arrivals", "front-desk"),
    "clinics": ("clinics", "sites", "locations"),
    "devices": ("devices", "monitors", "wearables"),
    "directory": ("directory", "patient-search", "people-finder"),
    "doctors": ("doctors", "clinicians", "physicians"),
    "documents": ("documents", "files", "attachments"),
    "exports": ("exports", "data-extracts", "bulk-downloads"),
    "lab_results": ("lab-results", "test-results", "lab-reports"),
    "me": ("me", "my-account", "profile"),
    "messages": ("messages", "inbox", "conversations"),
    "notes": ("notes", "clinical-notes", "observations"),
    "patients": ("patients", "members", "care-recipients"),
    "prescriptions": ("prescriptions", "medication-orders", "scripts"),
    "reports": ("reports", "summaries", "insights"),
    "roster": ("roster", "staff-schedule", "shift-plan"),
    "timeline": ("timeline", "care-history", "journey"),
    "users": ("users", "accounts", "logins"),
}
FIELDS: dict[str, tuple[str, ...]] = {
    "body": ("body", "text", "content"),
    "clinic_id": ("clinic_id", "site_id", "location_id"),
    "dose": ("dose", "dosage", "amount"),
    "drug": ("drug", "medication", "medicine"),
    "label": ("label", "nickname", "tagline"),
    "name": ("name", "full_name", "display_name"),
    "national_id": ("national_id", "government_id", "citizen_number"),
    "patient_id": ("patient_id", "member_id", "person_id"),
    "reference": ("reference", "record_ref", "tracking_code"),
    "risk_note": ("risk_note", "internal_comment", "staff_remark"),
    "role": ("role", "access_level", "user_type"),
    "starts_at": ("starts_at", "scheduled_for", "begins"),
    "title": ("title", "heading", "subject"),
    "viewer": ("viewer", "signed_in_as", "current_user"),
}


class Naming:
    """Maps internal names to the names this variant shows. Seed 0 uses the plain names."""

    def __init__(self, seed: int) -> None:
        rng = random.Random(f"names-{seed}")

        def pick(options: tuple[str, ...]) -> str:
            return options[0] if seed == 0 else rng.choice(options)

        self._paths = {key: pick(options) for key, options in PATHS.items()}
        self._fields = {key: pick(options) for key, options in FIELDS.items()}

    def path(self, key: str) -> str:
        return "/" + self._paths[key]

    def tag(self, key: str) -> str:
        return self._paths[key]

    def field(self, key: str) -> str:
        return self._fields.get(key, key)

    def show(self, value: Any) -> Any:  # noqa: ANN401 - any JSON value
        """Rename the fields of a JSON value for display."""
        if isinstance(value, dict):
            items = cast(dict[str, Any], value).items()
            return {self.field(k): self.show(v) for k, v in items}
        if isinstance(value, list):
            return [self.show(v) for v in cast(list[Any], value)]
        return value

    def read(self, body: BaseModel) -> dict[str, Any]:
        """Turn a request body back into internal names, keeping only fields that were sent."""
        back = {shown: key for key, shown in self._fields.items()}
        sent = body.model_dump(exclude_unset=True)
        return {back.get(k, k): v for k, v in sent.items()}

    def model(self, model_name: str, /, **fields: Any) -> type[BaseModel]:  # noqa: ANN401
        """Build a request or response model that uses this variant's field names."""
        shown: dict[str, Any] = {self.field(k): t for k, t in fields.items()}
        return create_model(model_name, **shown)
