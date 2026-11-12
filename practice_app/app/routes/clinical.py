"""Patient records and staff tools. The access-control loopholes are planted here."""

import uuid
from enum import Enum
from typing import Annotated, Any

import psycopg
from fastapi import FastAPI, HTTPException, Query

from practice_app.app.lab import Lab, Record, User, found
from practice_app.app.permissions import PRIVATE_FIELDS, ROLES, scope_for


def add(app: FastAPI, lab: Lab) -> None:
    n = lab.names
    signed_in = lab.signed_in(lab.tokens.standard)
    Appointment = n.model("Appointment", id=int, clinic_id=int, patient_id=int, title=str,
                          starts_at=str, reference=str)  # fmt: skip
    Note = n.model("Note", id=int, clinic_id=int, patient_id=int, body=str, reference=str)
    Patient = n.model("Patient", id=int, clinic_id=int, name=str, reference=str)
    Item = n.model("Item", id=int, title=str, reference=str)
    Prescription = n.model("Prescription", id=int, clinic_id=int, patient_id=int, drug=str,
                           dose=str, reference=str)  # fmt: skip
    NewPrescription = n.model("NewPrescription", patient_id=int, drug=str, dose=str)
    DoseChange = n.model("DoseChange", dose=str)
    RoleChange = n.model("RoleChange", role=str)

    # Appointments

    appointments = n.path("appointments")

    @app.get(appointments, tags=[n.tag("appointments")], summary="List appointments",
             responses=lab.docs(Appointment, many=True))  # fmt: skip
    def list_appointments(sort: Annotated[str, Query()] = "id", me: User = signed_in) -> Any:  # noqa: ANN401
        lab.allow(me, "appointments")
        where = f"clinic_id = {me.clinic_id}"
        if me.patient_id is not None:
            where += f" AND patient_id = {me.patient_id}"
        columns = {n.field(c): c for c in ("id", "title", "starts_at")}
        order = columns.get(sort)
        if order is None:
            if not lab.is_on("SQLI-06"):
                raise HTTPException(422, "Unknown sort field")
            order = sort
        try:
            rows = lab.raw(f"SELECT * FROM appointments WHERE {where} ORDER BY {order}")
        except psycopg.Error as error:
            raise HTTPException(400, "Could not sort") from error
        return lab.show(rows)

    @app.get(appointments + "/{item_id}", tags=[n.tag("appointments")],
             summary="Read an appointment", responses=lab.docs(Appointment))  # fmt: skip
    def read_appointment(item_id: int, me: User = signed_in) -> Any:  # noqa: ANN401
        row = found(lab.one("SELECT * FROM appointments WHERE id = %s", item_id))
        if lab.is_on("RBAC-01"):
            if row["clinic_id"] != me.clinic_id:
                raise HTTPException(404, "Not found")
        else:
            lab.allow(me, "appointments", row=row)
        return lab.show(row)

    # Notes

    @app.get(n.path("notes") + "/{item_id}", tags=[n.tag("notes")], summary="Read a note",
             responses=lab.docs(Note))  # fmt: skip
    def read_note(item_id: int, me: User = signed_in) -> Any:  # noqa: ANN401
        row = found(lab.one("SELECT * FROM notes WHERE id = %s", item_id))
        lab.allow(me, "notes", row=None if lab.is_on("RBAC-06") else row)
        return lab.show(row)

    # Patients

    @app.get(n.path("patients") + "/{item_id}", tags=[n.tag("patients")],
             summary="Read a patient", responses=lab.docs(Patient))  # fmt: skip
    def read_patient(item_id: int, me: User = signed_in) -> Any:  # noqa: ANN401
        row = found(lab.one("SELECT *, id AS patient_id FROM patients WHERE id = %s", item_id))
        lab.allow(me, "patients", row=row)
        del row["patient_id"]
        if not lab.is_on("RBAC-07"):
            for field, roles in PRIVATE_FIELDS["patients"].items():
                if me.role not in roles:
                    del row[field]
        return lab.show(row)

    # Prescriptions

    prescriptions = n.path("prescriptions")
    prescription_tag: list[str | Enum] = [n.tag("prescriptions")]

    @app.post(prescriptions, tags=prescription_tag, summary="Write a prescription",
              status_code=201, responses={201: {"model": Prescription}})  # fmt: skip
    def create_prescription(data: Record = lab.body(NewPrescription), me: User = signed_in) -> Any:  # noqa: ANN401
        lab.allow(me, "prescriptions", "create")
        patient = found(lab.one("SELECT * FROM patients WHERE id = %s", data["patient_id"]))
        if patient["clinic_id"] != me.clinic_id:
            raise HTTPException(404, "Not found")
        return lab.show(
            lab.one(
                "INSERT INTO prescriptions (clinic_id, patient_id, drug, dose, reference)"
                " VALUES (%s, %s, %s, %s, %s) RETURNING *",
                me.clinic_id, patient["id"], data["drug"], data["dose"],
                f"REF-{uuid.uuid4().hex[:14].upper()}",
            )
        )  # fmt: skip

    def reachable_prescription(me: User, item_id: int, action: str) -> None:
        row = found(lab.one("SELECT * FROM prescriptions WHERE id = %s", item_id))
        lab.allow(me, "prescriptions", "read" if lab.is_on("RBAC-05") else action, row)

    @app.get(prescriptions + "/{item_id}", tags=prescription_tag, summary="Read a prescription",
             responses=lab.docs(Prescription))  # fmt: skip
    def read_prescription(item_id: int, me: User = signed_in) -> Any:  # noqa: ANN401
        reachable_prescription(me, item_id, "read")
        return lab.show(lab.one("SELECT * FROM prescriptions WHERE id = %s", item_id))

    @app.put(prescriptions + "/{item_id}", tags=prescription_tag, summary="Change a dose",
             responses=lab.docs(Prescription))  # fmt: skip
    def change_prescription(
        item_id: int, data: Record = lab.body(DoseChange), me: User = signed_in
    ) -> Any:  # noqa: ANN401
        reachable_prescription(me, item_id, "update")
        dose = data["dose"]
        return lab.show(
            lab.one("UPDATE prescriptions SET dose = %s WHERE id = %s RETURNING *", dose, item_id)
        )

    @app.delete(prescriptions + "/{item_id}", tags=prescription_tag,
                summary="Delete a prescription", status_code=204)  # fmt: skip
    def delete_prescription(item_id: int, me: User = signed_in) -> None:
        reachable_prescription(me, item_id, "delete")
        lab.one("DELETE FROM prescriptions WHERE id = %s RETURNING id", item_id)

    # Staff tools

    @app.get(n.path("audit"), tags=[n.tag("audit")], summary="Read the activity log",
             responses=lab.docs(Item, many=True))  # fmt: skip
    def read_audit(me: User = signed_in) -> Any:  # noqa: ANN401
        if not (lab.is_on("RBAC-02") and me.role != "patient"):
            lab.allow(me, "audit")
        return lab.show(
            lab.all("SELECT id, title, reference FROM audit WHERE clinic_id = %s", me.clinic_id)
        )

    @app.get(n.path("exports"), tags=[n.tag("exports")], summary="Export the patient list",
             responses=lab.docs(Patient, many=True))  # fmt: skip
    def export_patients(me: User = signed_in) -> Any:  # noqa: ANN401
        if not (lab.is_on("RBAC-04") and me.role != "patient"):
            lab.allow(me, "exports")
        return lab.show(
            lab.all("SELECT id, clinic_id, name, reference FROM patients WHERE clinic_id = %s",
                    me.clinic_id)
        )  # fmt: skip

    @app.get(n.path("roster"), tags=[n.tag("roster")], summary="Read the staff schedule",
             responses=lab.docs(Item, many=True))  # fmt: skip
    def read_roster(me: User = signed_in) -> Any:  # noqa: ANN401
        role = me.token_role if lab.is_on("RBAC-08") else me.role
        if scope_for(role, "roster", "read") is None:
            raise HTTPException(403, "Not allowed")
        return lab.show(
            lab.all("SELECT id, name AS title, reference FROM users"
                    " WHERE clinic_id = %s AND role <> 'patient' ORDER BY id", me.clinic_id)
        )  # fmt: skip

    @app.put(n.path("users") + "/{item_id}/" + n.field("role"), tags=[n.tag("users")],
             summary="Change a staff member's role", status_code=204)  # fmt: skip
    def change_role(
        item_id: int, data: Record = lab.body(RoleChange), me: User = signed_in
    ) -> None:
        lab.allow(me, "users", "update_role")
        role = data["role"]
        target = found(lab.one("SELECT * FROM users WHERE id = %s", item_id))
        if target["clinic_id"] != me.clinic_id or target["role"] == "patient":
            raise HTTPException(404, "Not found")
        if role not in ROLES or role == "patient":
            raise HTTPException(422, "Unknown role")
        lab.one("UPDATE users SET role = %s WHERE id = %s RETURNING id", role, item_id)
